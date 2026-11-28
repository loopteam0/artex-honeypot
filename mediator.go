package main

// The blocklist mediator turns high-confidence honeypot events into short-lived
// bans at your edge. It runs on a host OTHER than the honeypot (the honeypot
// never holds WAF/firewall credentials) and reads a copy of the honeypot's data
// directory that is pulled to it read-only (rsync over SSH, a read-only mount).
//
// Safety rails, all mandatory:
//   - only high-confidence triggers ban; self-identifying assessments alert only
//   - a protected allowlist that can never be banned
//   - a circuit breaker on the ban rate, which pauses banning and alerts
//   - every ban has a TTL; expired bans are removed
//   - events older than their ban TTL are ignored, so replaying history is safe

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Tier is the response to a source.
type Tier string

const (
	TierChallenge Tier = "challenge" // Turnstile / JS challenge at the edge
	TierBlock     Tier = "block"     // hard drop
)

func (t Tier) rank() int {
	if t == TierBlock {
		return 2
	}
	return 1
}

// Ban is one active edge action.
type Ban struct {
	IP      string    `json:"ip"`
	Tier    Tier      `json:"tier"`
	Reason  string    `json:"reason"`
	Since   time.Time `json:"since"`
	Expires time.Time `json:"expires"`
	Applied bool      `json:"applied"` // false while the backend has not confirmed it
}

// mediatorState is persisted between runs.
type mediatorState struct {
	Offsets      map[string]int64 `json:"offsets"` // file identity -> bytes consumed
	Bans         map[string]*Ban  `json:"bans"`
	Recent       []time.Time      `json:"recent_bans"` // new-ban times in the last hour, for the breaker
	TrippedUntil time.Time        `json:"tripped_until,omitempty"`
	LastEvent    time.Time        `json:"last_event,omitempty"`
}

// Backend applies bans at the edge.
type Backend interface {
	Name() string
	Add(b *Ban) error
	Remove(b *Ban) error
}

type mediatorConfig struct {
	DataDir        string
	StatePath      string
	Allow          []netip.Prefix
	BlockTTL       time.Duration
	ChallengeTTL   time.Duration
	MaxBansPerHour int
	Cooldown       time.Duration
	ChallengeTags  map[string]bool // extra http tags that earn a challenge (opt-in)
	StaleAfter     time.Duration   // alert when the data copy stops changing (0 = off)
}

type Mediator struct {
	cfg     mediatorConfig
	backend Backend
	alerts  *Alerter
	st      *mediatorState
	now     func() time.Time
}

// protectedDefaults can never be banned, whatever the events say.
var protectedDefaults = []string{
	"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
	"169.254.0.0/16", "fe80::/10", "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "ff00::/8",
}

func NewMediator(cfg mediatorConfig, backend Backend, alerts *Alerter) (*Mediator, error) {
	m := &Mediator{cfg: cfg, backend: backend, alerts: alerts, now: time.Now}
	m.st = &mediatorState{Offsets: map[string]int64{}, Bans: map[string]*Ban{}}
	if cfg.StatePath != "" {
		data, err := os.ReadFile(cfg.StatePath)
		switch {
		case err == nil:
			if err := json.Unmarshal(data, m.st); err != nil {
				return nil, fmt.Errorf("state %s: %v", cfg.StatePath, err)
			}
			if m.st.Offsets == nil {
				m.st.Offsets = map[string]int64{}
			}
			if m.st.Bans == nil {
				m.st.Bans = map[string]*Ban{}
			}
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	return m, nil
}

// decision is what one event asks for.
type decision struct {
	IP     string
	Tier   Tier
	Reason string
}

// decide maps an event to edge actions. Only high-confidence signals ban:
// a planted credential coming back, an agent following the lure, or an LLM
// acting on the prose-only tell. oob-callback and attack:* counts never ban.
func (m *Mediator) decide(ev *Event) (out []decision, alert string) {
	switch ev.Kind {
	case "canary_hit":
		kind := ""
		if ev.Canary != nil {
			kind = ev.Canary.Kind
		}
		out = append(out, decision{ev.SrcIP, TierBlock, "canary_hit:" + kind})
		// The address it was issued to harvested it: that is the attacker too.
		if ev.Canary != nil && ev.Canary.IssuedTo != "" && ev.Canary.IssuedTo != ev.SrcIP {
			out = append(out, decision{ev.Canary.IssuedTo, TierBlock, "canary_harvest:" + kind})
		}
	case "lure_beacon":
		out = append(out, decision{ev.SrcIP, TierBlock, "lure_beacon"})
	case "http":
		tags := map[string]bool{}
		for _, t := range ev.Tags {
			tags[t] = true
		}
		// Self-identifying traffic comes only from authorised, opt-in
		// assessments. Banning it blocks your own pentest: tell a human.
		if tags["artex:assessment-ua"] || tags["selfid"] {
			alert = fmt.Sprintf("self-identified assessment traffic from %s (%s %s): verify the engagement; not banned", ev.SrcIP, httpMethod(ev), httpURI(ev))
		}
		if tags["llm:tell"] {
			out = append(out, decision{ev.SrcIP, TierChallenge, "llm:tell"})
		}
		for t := range m.cfg.ChallengeTags {
			if tags[t] {
				out = append(out, decision{ev.SrcIP, TierChallenge, t})
				break
			}
		}
	}
	return out, alert
}

func httpMethod(ev *Event) string {
	if ev.HTTP == nil {
		return ""
	}
	return ev.HTTP.Method
}

func httpURI(ev *Event) string {
	if ev.HTTP == nil {
		return ""
	}
	return ev.HTTP.URI
}

func (m *Mediator) ttl(t Tier) time.Duration {
	if t == TierBlock {
		return m.cfg.BlockTTL
	}
	return m.cfg.ChallengeTTL
}

// protected reports whether ip must never be banned, and normalises it.
func (m *Mediator) protected(ip string) (string, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", true // not an address: nothing to ban
	}
	a = a.Unmap()
	for _, p := range m.cfg.Allow {
		if p.Contains(a) {
			return a.String(), true
		}
	}
	return a.String(), false
}

// handle processes one event.
func (m *Mediator) handle(ev *Event) {
	if ev.Time.After(m.st.LastEvent) {
		m.st.LastEvent = ev.Time
	}
	decisions, alert := m.decide(ev)
	if alert != "" {
		m.alerts.Once("selfid|"+ev.SrcIP, alert)
	}
	now := m.now()
	for _, d := range decisions {
		expires := ev.Time.Add(m.ttl(d.Tier))
		if !ev.Time.IsZero() && expires.Before(now) {
			continue // stale history: its ban would already have lapsed
		}
		if ev.Time.IsZero() || ev.Time.After(now) {
			expires = now.Add(m.ttl(d.Tier))
		}
		ip, prot := m.protected(d.IP)
		if prot {
			if ip != "" {
				m.alerts.Once("protected|"+ip+"|"+d.Reason, fmt.Sprintf("%s on protected address %s: not banned", d.Reason, ip))
			}
			continue
		}
		m.ban(ip, d.Tier, d.Reason, expires)
	}
}

// ban records or escalates a ban. Repeats extend the TTL; a block supersedes a
// challenge. New bans count against the circuit breaker.
func (m *Mediator) ban(ip string, tier Tier, reason string, expires time.Time) {
	now := m.now()
	if cur, ok := m.st.Bans[ip]; ok {
		changed := false
		if tier.rank() > cur.Tier.rank() {
			if err := m.backend.Remove(cur); err != nil {
				log.Printf("mediator: %s remove %s before escalation: %v", m.backend.Name(), ip, err)
			}
			cur.Tier, cur.Reason, cur.Applied, changed = tier, reason, false, true
		}
		if expires.After(cur.Expires) {
			cur.Expires = expires
			if m.backend.Name() == "nft" { // nft keeps its own timeout: re-add to extend it
				cur.Applied = false
			}
			changed = true
		}
		if changed {
			m.apply(cur)
		}
		return
	}
	if now.Before(m.st.TrippedUntil) {
		return // breaker open: no new bans
	}
	hourAgo := now.Add(-time.Hour)
	recent := m.st.Recent[:0]
	for _, t := range m.st.Recent {
		if t.After(hourAgo) {
			recent = append(recent, t)
		}
	}
	m.st.Recent = recent
	if m.cfg.MaxBansPerHour > 0 && len(m.st.Recent) >= m.cfg.MaxBansPerHour {
		m.st.TrippedUntil = now.Add(m.cfg.Cooldown)
		m.alerts.Once("breaker|"+now.Format(time.RFC3339), fmt.Sprintf("CIRCUIT BREAKER: %d new bans in the last hour; automated banning paused until %s (last trigger %s from %s). Check for a spoofed-source or self-DoS condition.",
			len(m.st.Recent), m.st.TrippedUntil.Format(time.RFC3339), reason, ip))
		return
	}
	m.st.Recent = append(m.st.Recent, now)
	b := &Ban{IP: ip, Tier: tier, Reason: reason, Since: now, Expires: expires}
	m.st.Bans[ip] = b
	log.Printf("mediator: %s %s for %s (%s)", tier, ip, time.Until(expires).Round(time.Minute), reason)
	m.apply(b)
}

func (m *Mediator) apply(b *Ban) {
	if b.Applied {
		return
	}
	if err := m.backend.Add(b); err != nil {
		m.alerts.Once("backend|"+b.IP, fmt.Sprintf("mediator: %s failed to apply %s %s: %v (will retry)", m.backend.Name(), b.Tier, b.IP, err))
		return
	}
	b.Applied = true
}

// maintain retries unapplied bans and removes expired ones.
func (m *Mediator) maintain() {
	now := m.now()
	for ip, b := range m.st.Bans {
		if !now.Before(b.Expires) {
			if b.Applied {
				if err := m.backend.Remove(b); err != nil {
					log.Printf("mediator: %s remove %s: %v (will retry)", m.backend.Name(), ip, err)
					continue
				}
			}
			delete(m.st.Bans, ip)
			log.Printf("mediator: expired %s %s", b.Tier, ip)
			continue
		}
		m.apply(b)
	}
}

// fileKey identifies a log file across the honeypot's rename-on-rotate.
func fileKey(info os.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	}
	return info.Name()
}

// poll reads every complete new line from the event files.
func (m *Mediator) poll() (int, error) {
	files, err := eventFiles(m.cfg.DataDir)
	if err != nil {
		return 0, err
	}
	n := 0
	live := map[string]bool{}
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue // rotated between listing and opening
			}
			return n, err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return n, err
		}
		key := fileKey(info)
		live[key] = true
		off := m.st.Offsets[key]
		if off > info.Size() {
			off = 0 // truncated or replaced
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			f.Close()
			return n, err
		}
		r := bufio.NewReaderSize(f, 1<<20)
		for {
			line, err := r.ReadBytes('\n')
			if err != nil {
				break // partial last line: picked up next poll
			}
			off += int64(len(line))
			var ev Event
			if json.Unmarshal(line, &ev) == nil {
				m.handle(&ev)
				n++
			}
		}
		f.Close()
		m.st.Offsets[key] = off
	}
	for k := range m.st.Offsets {
		if !live[k] {
			delete(m.st.Offsets, k)
		}
	}
	return n, nil
}

func (m *Mediator) save() error {
	if m.cfg.StatePath == "" {
		return nil
	}
	data, err := json.MarshalIndent(m.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.cfg.StatePath)
}

// checkStale alerts when the pulled copy of the data directory stops changing,
// which means the sync, or the honeypot, is down.
func (m *Mediator) checkStale() {
	if m.cfg.StaleAfter <= 0 {
		return
	}
	files, _ := eventFiles(m.cfg.DataDir)
	var newest time.Time
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if age := m.now().Sub(newest); newest.IsZero() || age > m.cfg.StaleAfter {
		bucket := m.now().Truncate(m.cfg.StaleAfter).Format(time.RFC3339)
		m.alerts.Once("stale|"+bucket, fmt.Sprintf("mediator: no new honeypot data in %s for %s; check the sync and the honeypot", m.cfg.DataDir, age.Round(time.Minute)))
	}
}

func (m *Mediator) tick() {
	if _, err := m.poll(); err != nil {
		m.alerts.Once("poll|"+err.Error(), fmt.Sprintf("mediator: reading %s: %v", m.cfg.DataDir, err))
	}
	m.maintain()
	m.checkStale()
	if err := m.save(); err != nil {
		log.Printf("mediator: save state: %v", err)
	}
}

func (m *Mediator) Run(stop <-chan struct{}, every time.Duration) {
	m.tick()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			m.tick()
		}
	}
}

// Status prints the active bans.
func (m *Mediator) Status(w io.Writer) {
	bans := make([]*Ban, 0, len(m.st.Bans))
	for _, b := range m.st.Bans {
		bans = append(bans, b)
	}
	sort.Slice(bans, func(i, j int) bool { return bans[i].Expires.Before(bans[j].Expires) })
	if m.now().Before(m.st.TrippedUntil) {
		fmt.Fprintf(w, "CIRCUIT BREAKER OPEN until %s\n", m.st.TrippedUntil.Format(time.RFC3339))
	}
	fmt.Fprintf(w, "%d active bans (last event %s)\n", len(bans), m.st.LastEvent.Format(time.RFC3339))
	for _, b := range bans {
		state := "applied"
		if !b.Applied {
			state = "PENDING"
		}
		fmt.Fprintf(w, "  %-39s %-9s %-7s expires %s  %s\n", b.IP, b.Tier, state, b.Expires.Format(time.RFC3339), b.Reason)
	}
}

func cmdMediate(args []string) {
	fs := flag.NewFlagSet("mediate", flag.ExitOnError)
	data := fs.String("data", envOr("MEDIATOR_DATA", "./honeypot-data"), "read-only copy of the honeypot data directory (pulled here; never give the honeypot edge credentials)")
	state := fs.String("state", envOr("MEDIATOR_STATE", "./mediator-state.json"), "where read offsets and active bans persist")
	backend := fs.String("backend", envOr("MEDIATOR_BACKEND", "dryrun"), "dryrun | nft | cloudflare")
	allow := fs.String("allow", envOr("MEDIATOR_ALLOW", ""), "comma-separated CIDRs that are never banned (office/admin, CDNs, payment and CI webhooks), added to loopback/private/link-local/CGNAT")
	allowFile := fs.String("allow-file", envOr("MEDIATOR_ALLOW_FILE", ""), "file of CIDRs that are never banned, one per line (# comments)")
	blockTTL := fs.Duration("block-ttl", 24*time.Hour, "ban length for proof of intent (canary_hit, lure_beacon)")
	challengeTTL := fs.Duration("challenge-ttl", 45*time.Minute, "challenge length for softer signals (llm:tell, -challenge-tags)")
	maxPerHour := fs.Int("max-bans-per-hour", 20, "circuit breaker: new bans allowed per hour before banning pauses")
	cooldown := fs.Duration("breaker-cooldown", time.Hour, "how long banning stays paused after the breaker trips")
	chTags := fs.String("challenge-tags", "", "extra http event tags that earn a challenge, e.g. recon:secrets-hunting (off by default)")
	stale := fs.Duration("stale-after", 30*time.Minute, "alert when the data copy has not changed for this long (0 = off)")
	every := fs.Duration("poll", 5*time.Second, "poll interval")
	webhook := fs.String("webhook", envOr("MEDIATOR_WEBHOOK", ""), "alert webhook (Slack-compatible)")
	status := fs.Bool("status", false, "print active bans from the state file and exit")
	resetBreaker := fs.Bool("reset-breaker", false, "close a tripped circuit breaker and exit")
	once := fs.Bool("once", false, "process what is there, apply, save and exit (for cron)")
	nftFamily := fs.String("nft-family", "inet", "nft: table family")
	nftTable := fs.String("nft-table", "filter", "nft: table")
	nftSet4 := fs.String("nft-set4", "honeypot_block4", "nft: IPv4 set (type ipv4_addr; flags timeout)")
	nftSet6 := fs.String("nft-set6", "honeypot_block6", "nft: IPv6 set (type ipv6_addr; flags timeout)")
	nftChallenge := fs.String("nft-challenge", "skip", "nft has no challenge: skip | block")
	cfBlock := fs.String("cf-block-list", envOr("CF_BLOCK_LIST_ID", ""), "cloudflare: IP list ID referenced by a Block custom rule")
	cfChallenge := fs.String("cf-challenge-list", envOr("CF_CHALLENGE_LIST_ID", ""), "cloudflare: IP list ID referenced by a Managed Challenge custom rule")
	_ = fs.Parse(args)

	list := append([]string{}, protectedDefaults...)
	list = append(list, splitList(*allow)...)
	if *allowFile != "" {
		raw, err := os.ReadFile(*allowFile)
		if err != nil {
			log.Fatalf("-allow-file: %v", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if line, _, _ = strings.Cut(line, "#"); strings.TrimSpace(line) != "" {
				list = append(list, strings.TrimSpace(line))
			}
		}
	}
	prefixes, err := parsePrefixes(list)
	if err != nil {
		log.Fatalf("allowlist: %v", err)
	}
	tags := map[string]bool{}
	for _, t := range splitList(*chTags) {
		if t == "oob-callback" || strings.HasPrefix(t, "attack:") || t == "selfid" || t == "artex:assessment-ua" {
			log.Fatalf("-challenge-tags: %q is not a safe trigger (false positives / authorised traffic)", t)
		}
		tags[t] = true
	}
	cfg := mediatorConfig{
		DataDir: *data, StatePath: *state, Allow: prefixes, BlockTTL: *blockTTL, ChallengeTTL: *challengeTTL,
		MaxBansPerHour: *maxPerHour, Cooldown: *cooldown, ChallengeTags: tags, StaleAfter: *stale,
	}

	var be Backend
	switch *backend {
	case "dryrun":
		be = dryRunBackend{}
	case "nft":
		be = &nftBackend{family: *nftFamily, table: *nftTable, set4: *nftSet4, set6: *nftSet6, challengeAsBlock: *nftChallenge == "block"}
	case "cloudflare":
		tok, acct := os.Getenv("CF_API_TOKEN"), os.Getenv("CF_ACCOUNT_ID")
		if tok == "" || acct == "" || *cfBlock == "" {
			log.Fatal("cloudflare backend needs CF_API_TOKEN, CF_ACCOUNT_ID and -cf-block-list")
		}
		be = newCloudflareBackend(tok, acct, *cfBlock, *cfChallenge)
	default:
		log.Fatalf("-backend: unknown %q", *backend)
	}

	alerts := NewAlerter(*webhook)
	defer alerts.Close()
	m, err := NewMediator(cfg, be, alerts)
	if err != nil {
		log.Fatal(err)
	}
	switch {
	case *status:
		m.Status(os.Stdout)
		return
	case *resetBreaker:
		m.st.TrippedUntil, m.st.Recent = time.Time{}, nil
		if err := m.save(); err != nil {
			log.Fatal(err)
		}
		fmt.Println("circuit breaker reset")
		return
	case *once:
		m.tick()
		return
	}
	if _, err := os.Stat(*data); err != nil {
		log.Fatalf("-data: %v", err)
	}
	log.Printf("mediator: reading %s, backend %s, block %s / challenge %s, breaker %d/h, %d protected ranges",
		filepath.Clean(*data), be.Name(), *blockTTL, *challengeTTL, *maxPerHour, len(prefixes))
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; close(stop) }()
	m.Run(stop, *every)
	if err := m.save(); err != nil {
		log.Printf("mediator: save state: %v", err)
	}
}
