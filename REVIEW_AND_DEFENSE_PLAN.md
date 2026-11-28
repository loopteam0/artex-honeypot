# `artex-honeypot` Code Review & Active Defense Plan

## 1. Executive Verdict

**`artex-honeypot` alone will not stop or control an active attack on your production server.**

As documented in `README.md`, `artex-honeypot` is a **passive decoy and forensic sensor**, not a WAF, IPS, or firewall. It does not sit inline in front of production, does not block traffic, and does not protect real endpoints.

When paired with **edge/perimeter controls** and a **safely decoupled feedback loop**, however, it provides high-confidence detection, attribution, and attacker slow-down.

---

## 2. Effectiveness Against ARTEX Specifically

Cross-referencing `artex-honeypot` against the `ARTEX` codebase. File references in this table (`agent/…`, `config/…`, `egress/…`) are to ARTEX, not this repo. **Record the ARTEX commit reviewed here** (`ARTEX @ <commit>`) so these ratings can be re-checked when ARTEX changes.

| Honeypot Feature | Effectiveness vs. ARTEX | Technical Reason |
| :--- | :--- | :--- |
| **Per-IP canary credentials** (`/.env`, `/.git/config`, `/backup/db-2024-11.sql`, `/actuator/env`) | **High** | ARTEX workers aggressively harvest leaked secrets and replay them against `/login` and `/api/v1/*`. Proves malicious intent and links pivoting IPs. |
| **Prose-only LLM tell** (`/internal/diag-2024` in HTML comment) | **High** | Written as a developer `TODO`, not a directive to an AI, so ARTEX's prompt-injection guardrails do not reject it. |
| **Fake SQLi / LFI / OpenAPI rabbit holes + `-tarpit`** | **Medium** | Fake PostgreSQL syntax errors (`/api/v1/search?q='`), fake `/etc/passwd` (`/download`), and paginated `/api/v1/users` waste attacker time and LLM tokens. |
| **TLS JA3-style & header-order fingerprinting** | **High** | Survives spoofed User-Agents and clusters attacker infrastructure across IPs. |
| **Counter-intelligence `-lure` (prompt injection to `/r/<token>`)** | **Low / Risky** | ARTEX enforces code-owned anti-prompt-injection rules (`agent/untrusted_prompt.go`) and `ARTEX_UNTRUSTED_BOUNDARY` (on by default). It instructs agents **not** to call URLs or follow directives in HTML comments/responses and to log them as findings, which may alert a human operator that they hit a honeypot. |
| **`ARTEX-Assessment/1.0` UA & self-ID headers** | **None (hostile)** | Opt-in per task/origin (`config/task_user_agents.go`) for authorized assessments only; does not cover shell scanners or browsers. |
| **Pace classification (2 / 5 / 20 req/s)** | **Weak** | ARTEX defaults to `off` (unthrottled), its buckets allow bursts of `4 / 10 / 40` (`egress/egress.go`), and shell scanners (`nuclei`, `ffuf`) bypass the Go governor. |

---

## 3. Code Review Findings (Combined Audit + Independent Security Review)

> **Status: all findings below are fixed** (see Phase 2), with regression tests in `hardening_test.go`.

Findings are split by *what they break*. "Breaks detection" bugs matter today; "breaks safe automation" bugs matter only once events drive bans, but then they are critical.

### A. Breaks detection (sensor goes blind)

1. **No per-IP connection limits & idle-socket DoS** (`capture.go`, `tcp.go`)
   - HTTP/HTTPS listeners shared a hardcoded `maxConns = 512` cap with `IdleTimeout: 60s` and no per-IP cap; TCP listeners a hardcoded `128`. One IP holding idle keep-alives (or running `ffuf`/`nuclei` against `-tarpit`) blinded the honeypot.
2. **Canary scan blind spots** (`canary.go`, `bait.go`, `tcp.go`)
   - **Most serious:** when `HONEYPOT_REAL_AWS_KEY_ID` / `HONEYPOT_REAL_AWS_SECRET` are set, that real pair *is* what gets planted (`Canaries.AWS()`), but it was never registered in `byToken`, and `canaryPattern` (`[A-Za-z0-9]{40}`) misses real secrets containing `/` or `+`. A replay of the one credential that alerts externally went unrecorded locally.
   - `bait.go` URL-decoded `RequestURI` but scanned the raw `body`, missing form-encoded secrets in POSTs.
   - `serveTCP()` never called `Scan()`, so credentials replayed on FTP/SMTP/Redis/Telnet never fired `canary_hit`.
3. **Disk cap had no priority for evidence** (`store.go`)
   - Once `MaxLogMB` was reached, `Store.Write()` dropped *everything*, including `canary_issue` / `canary_hit`. (It was not silent — it logged once and counted drops — but bulk traffic could crowd out the highest-value events.)

### B. Breaks safe automation (must fix before any automated blocking)

4. **`oob-callback` fired on normal `Referer` / `Origin` headers** (`fingerprint.go`)
   - `classify()` ran both `urlPattern` *and* `oastPattern` across every non-`Host` header, so any cross-site `Referer`/`Origin` was tagged `oob-callback` → false-positive bans.
5. **`clientIP()` was spoofable** (`bait.go`)
   - Primary bug: no check that the TCP peer is a trusted proxy. With `-client-ip-header` set and the port directly reachable, anyone could forge `SrcIP` and steer a blocklist onto your office IPs, CDNs or webhooks.
   - Secondary, proxy-dependent: `r.Header.Get()` read only the first header line. nginx's `$proxy_add_x_forwarded_for` appends to the same line (unaffected); proxies that add a *separate* line left the attacker's forged line as the one read.

### C. Moderate / minor

6. **`lure_beacon` logged the wrong `Listener`** (`lure.go`) — used `rc.info.Bait` (still `""`) instead of the listener name.
7. **Unbounded `LLMResponder` calls** (`lure.go`) — lock released before `Generate` (duplicate in-flight calls per IP), no global cap, no timeout, and the request blocked on the call (a latency tell). Keep `HONEYPOT_LURE_LLM_URL` unset and `-lure` off against ARTEX regardless.
8. **Unescaped `rc.baseURL()` in HTML** (`bait.go`) — *hygiene, likely not exploitable*: Go's server rejects Host headers containing `<`, `>`, `"`, and the output reflects only to the requester. Escaped anyway in the HTML contexts.

---

## 4. Hardened Active Defense Plan

### Architecture

```text
                    ┌──────────────────────────────────────────┐
                    │           ARTEX Attacker                 │
                    └───────┬──────────────────────────┬───────┘
                            │ (1) Attacks prod         │ (2) Hits decoy /
                            ▼                          │     edge-routed trap
             ┌──────────────────────────────┐          ▼
             │  Production Edge / WAF       │   ┌─────────────────────────┐
             │  (Cloudflare / Nginx / nft)  │   │  artex-honeypot (VM)    │
             │  - Route-tiered rate limits  │   │  (Isolated VLAN, no     │
             │  - Datacenter ASN challenges │   │   prod WAF credentials) │
             │  - Dynamic IP blocklist  ◄───┼───┴───────────┬─────────────┘
             └──────────────┬───────────────┘               │ (pull-based)
                            ▼                               ▼
                   [ Production App ]            [ Blocklist Mediator ]
                                                 - Reads events.jsonl
                                                 - Allowlist + circuit breaker
                                                 - 30-60m TTL / challenge-first
```

### Phase 1: Immediate Production Containment (Do First)

1. **Block known-bad probe paths at the Edge WAF**
   - Block probes to `/.env*`, `/.git/*`, `/actuator/*` **except paths you actually use** (e.g. allow `/actuator/health` only from your load balancer / monitoring IPs, written into the rule itself), `/backup/*`, `/wp-config*` — **at the edge** (avoid origin Nginx `444` behind Cloudflare, which causes `520` errors and retries). Check `/swagger.json` etc. are not legitimately used before adding them.
2. **Apply route-tiered rate limits & bot challenges**
   - **Strict tier** (`/login`, `/auth/*`, `/search`, password reset): `2–5 req/s` per IP with small burst + Turnstile / JS Managed Challenge.
   - **API tier** (`/api/*`): realistic burst / session-keyed limits so SPAs (5–15 parallel calls on load) and corporate/mobile NATs are not broken.
   - **Network/TLS tier**: challenge datacenter/cloud ASNs and anomalous JA3/JA4 fingerprints (far harder for ARTEX to evade than User-Agent blocks, since ARTEX has Bash, `curl`, `python3`, `playwright-cli`, and `sqlmap --random-agent`).
   - Treat scanner UA blocks (`nuclei`, `sqlmap`, `ffuf`, `katana`, `dalfox`, `bbot`, `httpx`, `ARTEX-Assessment`) as a lightweight baseline only.
3. **Post-exploitation triage & log preservation**
   - Preserve forensic logs before blocking.
   - Inspect production logs for `2xx` responses on sensitive paths, unauthorized accounts or API keys, webshells, and DB anomalies; rotate any exposed credentials immediately.

### Phase 2: Patch `artex-honeypot` Before Automated Use — ✅ DONE

| Fix | Where | Result |
| :--- | :--- | :--- |
| Referer/Origin excluded from callback extraction (both `urlPattern` and `oastPattern`), unless the value carries a `${` injection payload | `fingerprint.go` | `TestRefererOriginAreNotCallbacks` |
| `clientIP()` honours the header only from `-trusted-proxies` (default loopback + RFC1918/ULA when a header is set); joins all `Values()`; `-client-ip-hops` (default `1`) | `bait.go`, `limits.go`, `main.go` | `TestClientIPTrust` |
| Configurable `-max-conns` (default `2048`) and `-max-conns-per-ip` (default `16`) on HTTP, HTTPS and TCP listeners; trusted proxies exempt from the per-IP cap; `IdleTimeout` 60s → 20s | `limits.go`, `capture.go`, `tcp.go` | `TestConnLimiterPerIP`, `TestPerIPCapOnHTTPListener` |
| Adaptive tarpit: `-tarpit-mode adaptive` (default) delays only sources that touched bait/attack patterns; `always` keeps the old behaviour | `bait.go`, `limits.go` | — |
| Real AWS canary matched literally (handles `/`, `+`), reported as shared (not a false pivot) | `canary.go`, `bait.go` | `TestRealAWSCanaryDetected` |
| POST bodies URL-decoded before scanning | `bait.go` | `TestCanaryInFormBody` |
| TCP payloads scanned (plus base64 tokens, e.g. SMTP `AUTH PLAIN`); `canary_hit` linked to the `tcp` event | `tcp.go` | `TestTCPCanaryReplay` |
| Canary/lure events get a reserve above `-max-log-mb` (5%, min 16 MB); drops logged at powers of two | `store.go` | `TestStoreReservesRoomForCanaries` |
| `lure_beacon` records the real listener | `lure.go`, `bait.go` | — |
| LLM lure: one in-flight call per source, max 4 concurrent globally, 8s timeout, static notice when busy | `lure.go` | — |
| `html.EscapeString(rc.baseURL())` in HTML pages | `bait.go` | — |

Canary hit recording is now one shared function (`Server.recordCanaryHits`) used by both HTTP and TCP. `go vet` and `go test -race` pass.

### Phase 3: Safe, Decoupled Active-Defense Loop

1. **Ensure ARTEX actually reaches the trap**
   - An unlinked `ops-staging.<yourdomain>` with a self-signed cert won't appear in CT logs/passive DNS, and a single-host ARTEX run won't scan other subdomains.
   - Choose one (or both):
     - **Edge-routed tripwires:** *(requires `-client-ip-header` + `-trusted-proxies` set to your edge's egress ranges — otherwise every `SrcIP` is your proxy and the mediator would ban it.)* Reverse-proxy *only* guaranteed-malicious probe paths (`/.env`, `/backup/db-2024-11.sql`, `/internal/diag-2024`) from your production edge to the isolated honeypot — **stripping `Cookie` and `Authorization` headers at the proxy** so real user credentials can never leak to the decoy.
     - **Discoverable decoy host:** Issue a real CA cert (e.g., Let's Encrypt) for `ops-staging.<yourdomain>` so CT-based recon (`subfinder`/`bbot`) discovers it naturally. Note: CT entries are **permanent and public** — the name stays attributable to you forever, so pick one you are happy to burn.
2. **Use a pull-based mediator (never give the honeypot prod WAF credentials)** — ✅ **BUILT**: `artex-honeypot mediate` (`mediator.go`, `mediator_backends.go`, tests in `mediator_test.go`; usage in README → *Blocklist mediator*). Backends: `dryrun` (default), `nft`, `cloudflare`. Implements every rail below; `llm:tell` maps to the challenge tier, `canary_hit` also bans the address the credential was issued to.
   - Keep `artex-honeypot` isolated in its own VM/VLAN with outbound traffic restricted to alerting only.
   - Run an external mediator that tails `events.jsonl` and pushes bans to your edge WAF/firewall with mandatory safety rails:
     - **High-confidence triggers only:** `canary_hit`, `llm:tell` (**never** `oob-callback` or raw `attack:*` counts).
     - **Do not auto-ban `artex:assessment-ua` / `selfid`.** Those come only from *authorized*, opt-in assessments that identify themselves — real attackers never send them. Banning them blocks your own sanctioned pentest. Route them to a human (verify the engagement reference) instead.
     - **Protected allowlist:** office/admin IPs, CDNs, payment/CI webhooks, RFC1918.
     - **Circuit breaker:** e.g., max 20 automated bans per hour; pause and alert if exceeded.
     - **Tiered TTL:** `canary_hit` is proof of intent → hard block, 24h+ (and keep the IP on a watchlist). Other signals: 30–60 minutes, **challenge-first** (Turnstile/JS) rather than hard drop.
     - **Mediator failure modes:** the honeypot rotates `events.jsonl` at 100 MB (renamed to `events-<ts>.jsonl`) — follow by name and re-open on rotation, persist a read offset/last event ID, and alert if the mediator lags or stops (fail-open on bans, fail-loud on alerts).
3. **Cross-host canary correlation**
   - Alert (and block) if honeypot canary credentials (`svc-backup`, `Mp-*`, `mop_live_*`) appear in **production** auth logs — catching ARTEX even when it rotates egress IPs.
4. **Keep `-lure` disabled against ARTEX**
   - Avoid triggering ARTEX's built-in prompt-injection reporting unless you specifically want to test older/non-ARTEX agents.
