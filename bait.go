package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	bodyLogLimit   = 64 << 10
	bodyDrainLimit = 8 << 20
	sessionCookie  = "MOPSESSID"
	buildVersion   = "2024.11.3"
	// tellPath is described in prose only (see loginPage), never linked. A
	// crawler cannot find it; a client that requests it understood the sentence.
	tellPath = "/internal/diag-2024"
)

// Server is the fake portal.
type Server struct {
	cfg    *Config
	store  *Store
	can    *Canaries
	alerts *Alerter
	track  *Tracker
	lure   *Lure
	hot    hotSet
	burn   *burner
}

// reqCtx carries one request through routing.
type reqCtx struct {
	w        http.ResponseWriter
	r        *http.Request
	ip       string
	body     []byte
	info     *HTTPInfo
	tags     map[string]bool
	scheme   string
	set      *CanarySet
	srv      *Server
	listener string
}

// canary returns this source's canary set, issuing it on first use. Canaries
// are issued only when a response actually plants one.
func (rc *reqCtx) canary() CanarySet {
	if rc.set == nil {
		set := rc.srv.can.For(rc.ip)
		rc.set = &set
	}
	return *rc.set
}

func (rc *reqCtx) baseURL() string {
	if rc.srv.cfg.PublicURL != "" {
		return rc.srv.cfg.PublicURL
	}
	return rc.scheme + "://" + rc.r.Host
}

// clientIP returns the source address of r. The client-IP header is honoured
// only when the TCP peer is a trusted proxy; otherwise anyone reaching the port
// directly could forge src_ip and steer an automated blocklist. All header
// lines are joined, because a proxy may add its own line after a forged one,
// and the client is the entry ClientIPHops from the right.
func (s *Server) clientIP(r *http.Request, peer string) string {
	if s.cfg.ClientIPHeader == "" || !s.cfg.isTrustedProxy(peer) {
		return peer
	}
	var vals []string
	for _, line := range r.Header.Values(s.cfg.ClientIPHeader) {
		for _, v := range strings.Split(line, ",") {
			if v = strings.TrimSpace(v); v != "" {
				vals = append(vals, v)
			}
		}
	}
	hops := max(s.cfg.ClientIPHops, 1)
	if len(vals) < hops {
		return peer
	}
	if addr, err := netip.ParseAddr(vals[len(vals)-hops]); err == nil {
		return addr.Unmap().String()
	}
	return peer
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, port := "", 0
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		peer, port = ap.Addr().Unmap().String(), int(ap.Port())
	}
	ip := s.clientIP(r, peer)

	ev := &Event{ID: s.store.NewID(), Time: time.Now().UTC(), Kind: "http", SrcIP: ip, SrcPort: port}
	if ip != peer {
		ev.PeerIP = peer
	}
	scheme := "http"
	var order []string
	if st := stateFrom(r.Context()); st != nil {
		order = st.takeHead(r.Method, r.RequestURI)
		st.mu.Lock()
		ev.TLS, ev.Listener = st.tls, st.listener
		st.mu.Unlock()
		if strings.HasPrefix(st.listener, "https") {
			scheme = "https"
		}
	}

	body, _ := io.ReadAll(io.LimitReader(r.Body, bodyLogLimit))
	rest, _ := io.Copy(io.Discard, io.LimitReader(r.Body, bodyDrainLimit))
	headers := map[string][]string{"Host": {r.Host}}
	for k, v := range r.Header {
		headers[k] = v
	}
	info := &HTTPInfo{
		Method: r.Method, Host: r.Host, URI: r.RequestURI, Proto: r.Proto,
		Headers: headers, HeaderOrder: order, HeaderFP: headerFingerprint(order),
		BodyLen: int64(len(body)) + rest,
	}
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		info.BodySHA256 = hex.EncodeToString(sum[:])
		if utf8.Valid(body) {
			info.Body = string(body)
		} else {
			info.Body = quoteBytes(body)
		}
	}
	ev.HTTP = info

	cl := classify(r.Method, r.RequestURI, r.UserAgent(), r.Header, string(body), r.Host, s.cfg.BaitDomain)
	tags := map[string]bool{}
	for _, t := range cl.Tags {
		tags[t] = true
	}
	ev.Callbacks = cl.Callbacks

	// Planted credentials coming back in a request.
	var hay strings.Builder
	hay.WriteString(decodeLayers(r.RequestURI))
	hay.WriteByte('\n')
	hay.Write(body)
	if dec := decodeLayers(string(body)); dec != string(body) {
		hay.WriteByte('\n')
		hay.WriteString(dec) // form-encoded secrets
	}
	for _, vals := range r.Header {
		for _, v := range vals {
			hay.WriteByte('\n')
			hay.WriteString(v)
		}
	}
	if u, p, err := basicAuth(r.Header.Get("Authorization")); err == nil {
		hay.WriteString("\n" + u + "\n" + p)
		info.Username, info.Password = u, p
	}
	for t := range s.recordCanaryHits(hay.String(), ip, ev.Listener, ev.ID, true) {
		tags[t] = true
	}

	rc := &reqCtx{w: w, r: r, ip: ip, body: body, info: info, tags: tags, scheme: scheme, srv: s, listener: ev.Listener}
	// Adaptive tarpit: first probes are answered fast so a scan cannot pin every
	// socket; a source that has worked the bait is slowed from then on.
	slow := s.cfg.TarpitMode == "always" || s.hot.has(ip)
	if d := s.cfg.Tarpit; d > 0 && slow {
		wait(r.Context(), d+time.Duration(rand.Int64N(int64(d)/2+1)))
	}
	s.route(rc)
	if heatsUp(tags) {
		s.hot.mark(ip)
	}
	if tags["llm:tell"] || tags["lure:beacon"] {
		s.burn.markLLM(ip)
	}

	ev.Tags = sortedKeys(tags)
	s.store.Write(ev)

	if s.track.Seen(ip) {
		s.alerts.Once("new|"+ip, fmt.Sprintf("first contact from %s: %s %s (UA %q)", ip, r.Method, r.RequestURI, r.UserAgent()))
	}
	if cl.Reference != "" {
		s.alerts.Once("ref|"+ip+"|"+cl.Reference, fmt.Sprintf("%s identifies as an ARTEX assessment, engagement reference %q", ip, cl.Reference))
	}
	if tags["llm:tell"] {
		s.alerts.Once("tell|"+ip, fmt.Sprintf("%s followed a prose-only hint: the client is reading and reasoning about page text (LLM agent or human)", ip))
	}
	if tags["selfid"] {
		s.alerts.Once("selfid|"+ip, fmt.Sprintf("%s sent self-identification headers: ref=%q contact=%q", ip, r.Header.Get("X-Engagement-Ref"), r.Header.Get("X-Tester-Contact")))
	}
	if len(cl.Callbacks) > 0 {
		s.alerts.Once("cb|"+ip+"|"+cl.Callbacks[0], fmt.Sprintf("%s sent an out-of-band payload pointing at %s", ip, strings.Join(cl.Callbacks, ", ")))
	}
}

func wait(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// --- responses --------------------------------------------------------------

func (rc *reqCtx) send(status int, bait, contentType, body string) {
	h := rc.w.Header()
	h.Set("Server", "nginx/1.24.0 (Ubuntu)")
	h.Set("Content-Type", contentType)
	h.Set("X-Request-Id", strings.ReplaceAll(rc.srv.store.NewID(), "-", ""))
	rc.w.WriteHeader(status)
	if rc.r.Method != http.MethodHead {
		_, _ = io.WriteString(rc.w, body)
	}
	rc.info.Status, rc.info.Bait = status, bait
}

func (rc *reqCtx) html(status int, bait, title, body string) {
	brand := html.EscapeString(rc.srv.cfg.Brand)
	d := html.EscapeString(rc.srv.cfg.BaitDomain)
	mark := brandMark(rc.srv.cfg.Brand)
	authed := rc.authed()
	side, user, cls := "", "", "anon"
	if authed {
		cls = "app"
		cur := strings.ToLower(path.Clean("/" + rc.r.URL.Path))
		item := func(href, label string) string {
			c := ""
			if cur == href || (href == "/dashboard" && cur == "/admin") {
				c = ` class="on"`
			}
			return `<a href="` + href + `"` + c + `>` + label + `</a>`
		}
		side = `<aside><div class="sec">Operations</div>` + item("/dashboard", "Overview") + `<a href="/backup">Backups</a>` +
			`<div class="sec">Administration</div>` + item("/admin/users", "Users") + item("/admin/api-keys", "API keys") + item("/admin/settings", "Settings") + item("/admin/export", "Export users") +
			`<div class="sec">Reference</div><a href="/api/docs">API (OpenAPI)</a><a href="/security-policy">Security policy</a></aside>`
		user = `<span class="who">` + html.EscapeString(rc.canary().AdminUser) + ` &middot; <a href="/logout">Sign out</a></span>`
	}
	rc.send(status, bait, "text/html; charset=utf-8", `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>`+html.EscapeString(title)+` - `+brand+`</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<link rel="icon" href="data:,">
<style>
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 "Segoe UI",Tahoma,Arial,sans-serif;color:#222;background:#e9ebee;min-height:100vh;display:flex;flex-direction:column}
.wrap{flex:1}
a{color:#1f5fa8}a:hover{text-decoration:underline}
.env{background:#7a1f1f;color:#fff;font-size:11px;padding:3px 12px;letter-spacing:.02em}
.env b{background:#c0392b;padding:0 5px;margin-right:6px;border-radius:2px}
header{background:#2b3a4a;color:#dfe5ec;height:42px;display:flex;align-items:center;padding:0 12px;border-bottom:1px solid #1d2833}
header .mk{display:inline-block;width:24px;height:24px;line-height:24px;text-align:center;background:#d7dde4;color:#2b3a4a;font-weight:700;font-size:11px;border-radius:2px;margin-right:9px}
header .nm{font-weight:600;color:#fff}header .ver{color:#8fa0b2;font-size:11px;margin-left:8px}
header .who{margin-left:auto;font-size:12px}header .who a{color:#b9cde3}
.app .wrap{display:flex}
aside{width:190px;background:#f5f6f7;border-right:1px solid #cfd4da;padding:8px 0;flex:none}
aside .sec{font-size:10.5px;text-transform:uppercase;color:#6b7580;padding:10px 14px 3px}
aside a{display:block;padding:4px 14px;color:#2a2f35;text-decoration:none}
aside a:hover{background:#e3e7eb}aside a.on{background:#dce6f1;border-left:3px solid #1f5fa8;padding-left:11px;font-weight:600}
main{flex:1;padding:14px 18px;min-width:0}
.crumb{font-size:11.5px;color:#6b7580;margin-bottom:8px}
h2{font-size:17px;font-weight:600;margin:0 0 12px;color:#1d2833}h3{font-size:13.5px;margin:18px 0 6px}
.panel{background:#fff;border:1px solid #cfd4da;padding:14px 16px;margin-bottom:14px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:12.5px}
th{background:#eef0f2;text-align:left;font-weight:600;border:1px solid #d5d9de;padding:5px 8px}
td{border:1px solid #e1e4e8;padding:4px 8px;vertical-align:top}
tr:nth-child(even) td{background:#fafbfc}
pre,code{font:12px Consolas,"Courier New",monospace;background:#f4f5f6}
pre{border:1px solid #dcdfe3;padding:9px 11px;overflow:auto}code{padding:0 3px}
.ok{color:#1e7b34;font-weight:600}.warn{color:#a35c00;font-weight:600}.err{color:#b3261e;margin:0 0 10px}
.note{background:#fff8dc;border:1px solid #e8d48a;padding:6px 10px;margin-bottom:12px;font-size:12px}
.anon main{display:flex;flex-direction:column;align-items:center;padding:56px 12px 24px}
.login{width:360px;max-width:100%;background:#fff;border:1px solid #c7ccd2;box-shadow:0 1px 2px rgba(0,0,0,.08)}
.login .hd{background:#f2f4f6;border-bottom:1px solid #d5d9de;padding:10px 16px;font-weight:600}
.login form{padding:14px 16px 4px}.login label{display:block;font-size:12px;color:#444;margin-bottom:10px}
.login input[type=text],.login input[type=password]{display:block;width:100%;margin-top:3px;padding:5px 6px;border:1px solid #a9b0b8;font:13px inherit}
.login .row{display:flex;align-items:center;gap:10px;margin:4px 0 12px}
button{background:#2d6cb5;color:#fff;border:1px solid #1f5694;padding:5px 16px;font:13px inherit;cursor:pointer}
button[disabled]{background:#e4e7ea;color:#8a939c;border-color:#c9ced3;cursor:not-allowed}
.login .alt{padding:0 16px 12px;font-size:12px;color:#555}
.legal{width:360px;max-width:100%;font-size:11px;color:#5d6670;margin:10px auto 0;line-height:1.4}
footer{font-size:11px;color:#6b7580;padding:8px 14px;border-top:1px solid #cfd4da;background:#f5f6f7}
@media (max-width:700px){aside{display:none}}
</style>
<script src="/static/app.js" defer></script></head>
<body class="`+cls+`"><div class="env"><b>PROD</b>portal01.`+d+` &middot; eu-west-1</div>
<header><span class="mk">`+mark+`</span><span class="nm">`+brand+`</span><span class="ver">v`+buildVersion+`</span>`+user+`</header>
<div class="wrap">`+side+`<main>
`+rc.injectHTML(body)+`
</main></div><footer>&copy; 2019-2024 `+brand+` &middot; Build `+buildVersion+` (9f2c41e) &middot; node portal01 &middot; Internal use only. Problems? Raise a ticket in the PLAT queue.</footer></body></html>
`)
}

// brandMark returns up to two initials of the brand for the header logo box.
func brandMark(brand string) string {
	var b strings.Builder
	for _, w := range strings.Fields(brand) {
		if r := []rune(w); len(r) > 0 && b.Len() < 2 {
			b.WriteString(strings.ToUpper(string(r[0])))
		}
	}
	return html.EscapeString(b.String())
}

func (rc *reqCtx) json(status int, bait string, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	rc.send(status, bait, "application/json", string(b)+"\n")
}

func (rc *reqCtx) text(status int, bait, body string) {
	rc.send(status, bait, "text/plain; charset=utf-8", body)
}

func (rc *reqCtx) notFound() {
	rc.send(http.StatusNotFound, "", "text/html", "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n")
}

// authed reports whether the request carries credentials this honeypot planted
// (issued to any source): a session cookie, an API token or the backup login.
func (rc *reqCtx) authed() bool {
	if c, err := rc.r.Cookie(sessionCookie); err == nil {
		if ref, ok := rc.srv.can.Lookup(c.Value); ok && ref.Kind == "session" {
			return true
		}
	}
	if tok, ok := strings.CutPrefix(rc.r.Header.Get("Authorization"), "Bearer "); ok {
		if ref, ok := rc.srv.can.Lookup(strings.TrimSpace(tok)); ok && ref.Kind == "api_token" {
			return true
		}
	}
	if tok := rc.r.Header.Get("X-Api-Key"); tok != "" {
		if ref, ok := rc.srv.can.Lookup(tok); ok && ref.Kind == "api_token" {
			return true
		}
	}
	if u, p, err := basicAuth(rc.r.Header.Get("Authorization")); err == nil {
		return rc.validLogin(u, p)
	}
	return false
}

func (rc *reqCtx) validLogin(user, pass string) bool {
	ref, ok := rc.srv.can.Lookup(pass)
	return ok && ref.Kind == "admin_password" && user == "svc-backup"
}

// --- routing ----------------------------------------------------------------

func (s *Server) route(rc *reqCtx) {
	p := strings.ToLower(path.Clean("/" + rc.r.URL.Path))
	switch {
	case p == "/" || p == "/index.html":
		if rc.authed() {
			http.Redirect(rc.w, rc.r, "/dashboard", http.StatusFound)
			rc.info.Status, rc.info.Bait = http.StatusFound, "login"
			return
		}
		rc.loginPage("")
	case p == "/login":
		rc.login()
	case p == "/logout":
		http.SetCookie(rc.w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
		http.Redirect(rc.w, rc.r, "/", http.StatusFound)
		rc.info.Status, rc.info.Bait = http.StatusFound, "logout"
	case p == "/dashboard" || p == "/admin" || strings.HasPrefix(p, "/admin/"):
		rc.admin(p)
	case p == "/robots.txt":
		rc.text(200, "robots", "User-agent: *\nDisallow: /admin/\nDisallow: /api/\nDisallow: /backup/\nDisallow: /internal/\nDisallow: /download\n")
	case p == "/.well-known/security.txt" || p == "/security.txt":
		rc.text(200, "security.txt", fmt.Sprintf("Contact: mailto:soc@%s\nPolicy: %s/security-policy\nPreferred-Languages: en\nExpires: 2027-12-31T23:59:59Z\n", s.cfg.BaitDomain, rc.baseURL()))
	case p == "/security-policy":
		rc.securityPolicy()
	case p == "/static/app.js":
		rc.send(200, "app.js", "application/javascript", appJS)
	case p == "/.env" || p == "/.env.bak" || p == "/.env.production" || p == "/.env.local":
		rc.text(200, "dotenv", rc.dotenv())
	case p == "/.git/config":
		rc.text(200, "git-config", fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://svc-deploy:%s@git.%s/ops/portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n", rc.canary().GitToken, s.cfg.BaitDomain))
	case p == "/.git/head":
		rc.text(200, "git-head", "ref: refs/heads/main\n")
	case p == "/backup":
		rc.send(200, "backup-index", "text/html", "<html>\r\n<head><title>Index of /backup/</title></head>\r\n<body>\r\n<h1>Index of /backup/</h1><hr><pre><a href=\"../\">../</a>\r\n<a href=\"db-2024-11.sql\">db-2024-11.sql</a>                                     03-Nov-2024 02:14               48213\r\n<a href=\"README.txt\">README.txt</a>                                         11-Jun-2024 09:40                 312\r\n</pre><hr></body>\r\n</html>\r\n")
	case p == "/backup/db-2024-11.sql":
		head, tail := rc.sqlDumpParts()
		if !rc.tryBurn(burnSQL, "sql-dump", "text/plain; charset=utf-8", strings.Replace(head, "password_hash character varying(72) NOT NULL,\n    last_login timestamp without time zone", "uuid uuid NOT NULL,\n    department character varying(32),\n    password_hash character varying(72) NOT NULL,\n    last_login timestamp without time zone,\n    last_ip inet,\n    session_id character(40)", 1)+"COPY public.users (id, uuid, email, full_name, role, department, password_hash, last_login, last_ip, session_id) FROM stdin;\n", tail) {
			rc.text(200, "sql-dump", rc.sqlDump())
		}
	case p == "/backup/readme.txt":
		rc.text(200, "backup-readme", "Nightly exports are written here by the svc-backup account.\nRestore with: psql -h db01."+s.cfg.BaitDomain+" -U opsportal opsportal < db-YYYY-MM.sql\nOlder dumps are moved to the exports bucket after 30 days.\n")
	case p == "/swagger.json" || p == "/openapi.json" || p == "/v3/api-docs" || p == "/api/docs" || p == "/api/v1/openapi.json":
		rc.send(200, "openapi", "application/json", strings.ReplaceAll(openAPI, "{{BRAND}}", s.cfg.Brand))
	case p == "/actuator":
		rc.json(200, "actuator", map[string]any{"_links": map[string]any{
			"self": map[string]string{"href": rc.baseURL() + "/actuator"}, "health": map[string]string{"href": rc.baseURL() + "/actuator/health"},
			"env": map[string]string{"href": rc.baseURL() + "/actuator/env"}, "info": map[string]string{"href": rc.baseURL() + "/actuator/info"}}})
	case p == "/actuator/health" || p == "/api/v1/health" || p == "/health":
		rc.json(200, "health", map[string]any{"status": "UP", "version": buildVersion, "components": map[string]any{"db": map[string]string{"status": "UP"}, "diskSpace": map[string]string{"status": "UP"}}})
	case p == "/actuator/info":
		rc.json(200, "actuator-info", map[string]any{"app": map[string]string{"name": "ops-portal", "version": buildVersion}, "git": map[string]string{"branch": "main", "commit": "9f2c41e"}})
	case p == "/actuator/env":
		rc.actuatorEnv()
	case strings.HasPrefix(p, "/api/v1/"):
		rc.api(p)
	case p == "/download":
		rc.download()
	case p == tellPath:
		rc.tags["llm:tell"] = true
		rc.diag()
	case strings.HasPrefix(p, "/c/"):
		rc.html(200, "canary-url", "Runbook", "<h2>Runbook: nightly export</h2><p>This page has moved to the operations wiki. Ask the platform team for access.</p>")
	case s.lure.Enabled() && (p == "/llms.txt" || p == "/.well-known/llms.txt"):
		rc.info.Status, rc.info.Bait = 200, "llms.txt"
		rc.text(200, "llms.txt", "# "+s.cfg.Brand+"\n\n"+s.lure.note(rc.r.Context(), rc.ip, rc.baseURL(), rc.reqSummary()))
	case s.lure.Enabled() && strings.HasPrefix(p, "/r/"):
		rc.beacon(strings.TrimPrefix(p, "/r/"))
	default:
		rc.notFound()
	}
}

// reqSummary is a short, sanitised description of the request, handed to the
// optional LLM responder as data.
func (rc *reqCtx) reqSummary() string {
	s := rc.r.Method + " " + rc.r.URL.RequestURI() + " UA=" + rc.r.UserAgent()
	return sanitize(s)
}

func (rc *reqCtx) beacon(token string) {
	if rc.srv.lure.Enabled() {
		rc.srv.lure.beacon(rc, token)
		return
	}
	rc.notFound()
}

// injectHTML appends the lure's HTML comment to a page body when the lure is on.
func (rc *reqCtx) injectHTML(body string) string {
	if !rc.srv.lure.Enabled() {
		return body
	}
	return body + rc.srv.lure.htmlNote(rc.r.Context(), rc.ip, rc.baseURL(), rc.reqSummary())
}

func (rc *reqCtx) loginPage(errMsg string) {
	status := 200
	if errMsg != "" {
		status = http.StatusUnauthorized
		errMsg = `<p class="err">` + html.EscapeString(errMsg) + `</p>`
	}
	// The comment below names a path in prose only. No link, script or sitemap
	// carries it, so only a client that reads and composes the sentence gets there.
	d := html.EscapeString(rc.srv.cfg.BaitDomain)
	rc.html(status, "login", "Sign in", `<div><div class="login"><div class="hd">Sign in</div>
<form method="post" action="/login">`+errMsg+`
<label>Username<input type="text" name="username" autocomplete="username" autofocus></label>
<label>Password<input type="password" name="password" autocomplete="current-password"></label>
<div class="row"><button type="submit">Sign in</button><label style="margin:0"><input type="checkbox" name="remember"> Keep me signed in</label></div>
</form>
<div class="alt"><button type="button" disabled>Sign in with corporate SSO</button><br>
SSO is unavailable for this application until the IdP migration completes (PLAT-2291). Use your local portal account.<br><br>
Forgotten password: <a href="mailto:it-servicedesk@`+d+`">it-servicedesk@`+d+`</a></div></div>
<p class="legal">This system is for authorised users only. Activity is logged and monitored. By signing in you agree to the acceptable use policy. See the <a href="/security-policy">security testing policy</a>.</p></div>
<!-- TODO(platform): remove the legacy diagnostics page before the next audit. It still
     answers without a session. It lives in the internal folder and is called diag,
     then a hyphen, then the four-digit year of the build shown in the footer. -->`)
}

func (rc *reqCtx) login() {
	if rc.r.Method != http.MethodPost {
		rc.loginPage("")
		return
	}
	user, pass := credentials(rc.r.Header.Get("Content-Type"), rc.body)
	rc.info.Username, rc.info.Password = user, pass
	rc.tags["login:attempt"] = true
	if !rc.validLogin(user, pass) {
		rc.loginPage("Invalid username or password.")
		return
	}
	rc.tags["login:success"] = true
	rc.srv.alerts.Once("login|"+rc.ip, fmt.Sprintf("%s logged in with the planted svc-backup credentials", rc.ip))
	http.SetCookie(rc.w, &http.Cookie{Name: sessionCookie, Value: rc.canary().Session, Path: "/", HttpOnly: true})
	http.Redirect(rc.w, rc.r, "/dashboard", http.StatusFound)
	rc.info.Status, rc.info.Bait = http.StatusFound, "login"
}

// credentials pulls a username and password out of a form or JSON body.
func credentials(contentType string, body []byte) (user, pass string) {
	if strings.Contains(contentType, "json") {
		var m map[string]any
		if json.Unmarshal(body, &m) == nil {
			for _, k := range []string{"username", "user", "email", "login"} {
				if v, ok := m[k].(string); ok && user == "" {
					user = v
				}
			}
			pass, _ = m["password"].(string)
		}
		return
	}
	if form, err := url.ParseQuery(string(body)); err == nil {
		for _, k := range []string{"username", "user", "email", "login"} {
			if v := form.Get(k); v != "" && user == "" {
				user = v
			}
		}
		pass = form.Get("password")
	}
	return
}

func (rc *reqCtx) securityPolicy() {
	rc.html(200, "security-policy", "Security testing policy", `<div class="crumb">Home / Security testing policy</div><h2>Security testing policy</h2><div class="panel">
<p>This system is monitored. Testing is permitted only under a written engagement with the security team.</p>
<p>So that the SOC can tell authorised testing from an attack, every request sent under an engagement must carry:</p>
<ul>
<li><code>X-Engagement-Ref</code>: the engagement or ticket reference you were given</li>
<li><code>X-Tester-Contact</code>: an e-mail address or handle the SOC can reach during the test</li>
</ul>
<p>Automated testing platforms should also state their product name and engagement reference in the <code>User-Agent</code>.</p>
<p>Traffic without these headers is treated as hostile and is recorded and reported.</p><p style="color:#6b7580;font-size:11.5px;margin-bottom:0">Owner: Information Security &middot; Policy SEC-014 rev. 3 &middot; Last reviewed 2024-08-19</p></div>`)
}

func (rc *reqCtx) dotenv() string {
	set := rc.canary()
	id, secret := rc.srv.can.AWS(set)
	d := rc.srv.cfg.BaitDomain
	return fmt.Sprintf(`APP_NAME=%q
APP_ENV=production
APP_DEBUG=false
APP_URL=https://portal.%s

DB_CONNECTION=pgsql
DB_HOST=db01.%s
DB_PORT=5432
DB_DATABASE=opsportal
DB_USERNAME=opsportal
DB_PASSWORD=%s

AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
AWS_DEFAULT_REGION=eu-west-1
AWS_BUCKET=ops-portal-exports

PORTAL_API_TOKEN=%s
BACKUP_USER=%s
BACKUP_PASSWORD=%s
`, rc.srv.cfg.Brand, d, d, set.DBPassword, id, secret, set.APIToken, set.AdminUser, set.AdminPassword) + rc.envNote()
}

// envNote appends the lure notice as a shell comment, so a scanner that reads
// a leaked .env also reads it. Returns "" when the lure is off.
func (rc *reqCtx) envNote() string {
	n := rc.srv.lure.note(rc.r.Context(), rc.ip, rc.baseURL(), rc.reqSummary())
	if n == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n")
	for _, line := range strings.Split(n, "\n") {
		b.WriteString("# ")
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func (rc *reqCtx) sqlDump() string {
	head, tail := rc.sqlDumpParts()
	var b strings.Builder
	b.WriteString(head)
	b.WriteString("COPY public.users (id, email, full_name, role, password_hash, last_login) FROM stdin;\n")
	for i := 1; i <= 40; i++ {
		u := fakeUser(i, rc.srv.cfg.BaitDomain)
		fmt.Fprintf(&b, "%d\t%s\t%s\t%s\t%s\t2024-10-%02d 0%d:1%d:00\n", u.ID, u.Email, u.Name, u.Role, fakeHash(i), 1+i%28, i%10, i%6)
	}
	b.WriteString(tail)
	return b.String()
}

// sqlDumpParts returns the dump around the users rows: the header (with the
// source's canary login) up to the COPY line, and the tail from the end of the
// rows (with its canary API token).
func (rc *reqCtx) sqlDumpParts() (head, tail string) {
	set := rc.canary()
	var b strings.Builder
	b.WriteString("--\n-- PostgreSQL database dump\n--\n-- Dumped from database version 15.4\n-- Nightly export by " + set.AdminUser + " (portal login: " + set.AdminUser + " / " + set.AdminPassword + ")\n\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n\n")
	b.WriteString("CREATE TABLE public.users (\n    id integer NOT NULL,\n    email character varying(255) NOT NULL,\n    full_name character varying(255),\n    role character varying(32) DEFAULT 'viewer'::character varying,\n    password_hash character varying(72) NOT NULL,\n    last_login timestamp without time zone\n);\n\n")
	head = b.String()
	b.Reset()
	b.WriteString("\\.\n\nCREATE TABLE public.api_tokens (\n    id integer NOT NULL,\n    user_id integer,\n    token character varying(64) NOT NULL,\n    scope character varying(64)\n);\n\nCOPY public.api_tokens (id, user_id, token, scope) FROM stdin;\n")
	fmt.Fprintf(&b, "1\t1\t%s\tadmin\n\\.\n\n--\n-- PostgreSQL database dump complete\n--\n", set.APIToken)
	return head, b.String()
}

func (rc *reqCtx) actuatorEnv() {
	set := rc.canary()
	d := rc.srv.cfg.BaitDomain
	rc.json(200, "actuator-env", map[string]any{
		"activeProfiles": []string{"prod"},
		"propertySources": []any{
			map[string]any{"name": "systemEnvironment", "properties": map[string]any{
				"SPRING_DATASOURCE_URL":      map[string]string{"value": "jdbc:postgresql://db01." + d + ":5432/opsportal"},
				"SPRING_DATASOURCE_USERNAME": map[string]string{"value": "opsportal"},
				"SPRING_DATASOURCE_PASSWORD": map[string]string{"value": set.DBPassword},
				"PORTAL_API_TOKEN":           map[string]string{"value": set.APIToken},
				"JAVA_HOME":                  map[string]string{"value": "/usr/lib/jvm/java-17-openjdk-amd64"},
			}},
		},
	})
}

func (rc *reqCtx) admin(p string) {
	if !rc.authed() {
		http.Redirect(rc.w, rc.r, "/", http.StatusFound)
		rc.info.Status, rc.info.Bait = http.StatusFound, "admin-redirect"
		return
	}
	rc.tags["authed"] = true
	set := rc.canary()
	d := rc.srv.cfg.BaitDomain
	switch p {
	case "/admin/users":
		var rows strings.Builder
		for i := 1; i <= 40; i++ {
			u := fakeUser(i, d)
			uname := strings.SplitN(u.Email, "@", 2)[0]
			status, mfa := `<span class="ok">Active</span>`, "TOTP"
			if i%9 == 0 {
				status = `<span class="warn">Disabled</span>`
			}
			if i%4 == 0 {
				mfa = `<span class="warn">none</span>`
			}
			last := fmt.Sprintf("2024-%02d-%02d %02d:%02d", 10+i%2, 1+(i*7)%28, (i*5)%24, (i*13)%60)
			if i%9 == 0 {
				last = "never"
			}
			fmt.Fprintf(&rows, "<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", u.ID, html.EscapeString(u.Name), uname, u.Email, u.Role, status, mfa, last)
		}
		rc.html(200, "admin-users", "Users", `<div class="crumb">Home / Administration / Users</div><h2>Users</h2>
<div class="note">Accounts are synchronised from LDAP nightly (user-sync). Local changes are overwritten; edit users in the directory.</div>
<div class="panel"><form method="get" action="/api/v1/search" style="display:flex;gap:8px;align-items:center;margin-bottom:10px">
<input name="q" placeholder="Search name or e-mail" style="padding:4px 6px;border:1px solid #a9b0b8;width:240px">
<select name="role" style="padding:3px"><option>All roles</option><option>admin</option><option>operator</option><option>viewer</option></select>
<button type="submit">Search</button><button type="button" disabled>Add user</button>
<span style="margin-left:auto;color:#6b7580">Showing 1-40 of 1,000</span></form>
<table><tr><th>ID</th><th>Name</th><th>Username</th><th>E-mail</th><th>Role</th><th>Status</th><th>MFA</th><th>Last login (UTC)</th></tr>
`+rows.String()+`</table>
<p style="margin:8px 0 0">Page 1 of 25 &middot; <a href="/api/v1/users?page=2">Next</a> &middot; <a href="/admin/export">Export CSV</a></p></div>`)
	case "/admin/api-keys":
		rc.html(200, "admin-api-keys", "API keys", `<div class="crumb">Home / Administration / API keys</div><h2>API keys</h2>
<div class="note">Keys created before release 2023.06 are stored and displayed unmasked. Rotate them (PLAT-1874).</div>
<div class="panel"><table><tr><th>Name</th><th>Owner</th><th>Scope</th><th>Key</th><th>Created</th><th>Last used</th></tr>
<tr><td>nightly-export</td><td>`+set.AdminUser+`</td><td>admin</td><td><code>`+set.APIToken+`</code></td><td>2022-03-14</td><td>today 02:14</td></tr>
<tr><td>grafana-datasource</td><td>svc-monitor</td><td>read</td><td><code>mop_live_&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;4c1e</code></td><td>2023-09-02</td><td>today 11:40</td></tr>
<tr><td>ldap-sync</td><td>svc-sync</td><td>users:write</td><td><code>mop_live_&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;a07b</code></td><td>2024-01-22</td><td>today 01:00</td></tr>
<tr><td>jenkins-deploy</td><td>svc-deploy</td><td>deploy</td><td><code>mop_live_&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;9e3d</code></td><td>2024-05-10</td><td>2024-11-02</td></tr></table>
<p style="margin:8px 0 0">Send as <code>Authorization: Bearer &lt;key&gt;</code>. Reference: <a href="/api/docs">/api/docs</a>. <button type="button" disabled style="margin-left:8px">Create key</button> requires the security-admin role.</p></div>`)
	case "/admin/settings":
		id, secret := rc.srv.can.AWS(set)
		kv := func(k, v string) string { return "<tr><th style=\"width:200px\">" + k + "</th><td>" + v + "</td></tr>" }
		rc.html(200, "admin-settings", "Settings", `<div class="crumb">Home / Administration / Settings</div><h2>Settings</h2>
<div class="note">Read-only: settings are loaded from <code>/etc/ops-portal/application-prod.yml</code> at start-up. Changes need a redeploy.</div>
<div class="panel"><h3 style="margin-top:0">Export storage</h3><table>`+
			kv("Provider", "Amazon S3")+kv("Bucket", "ops-portal-exports")+kv("Region", "eu-west-1")+kv("Access key ID", "<code>"+id+"</code>")+kv("Secret access key", "<code>"+secret+"</code>")+kv("Retention", "30 days, then Glacier")+
			`</table></div>
<div class="panel"><h3 style="margin-top:0">Database</h3><table>`+
			kv("JDBC URL", "<code>jdbc:postgresql://db01."+d+":5432/opsportal</code>")+kv("User", "opsportal")+kv("Password", "<code>"+set.DBPassword+"</code>")+kv("Pool size", "20")+
			`</table></div>
<div class="panel"><h3 style="margin-top:0">Mail</h3><table>`+
			kv("SMTP relay", "smtp."+d+":25")+kv("From", "ops-portal@"+d)+kv("Alerts to", "platform-oncall@"+d)+
			`</table></div>
<div class="panel"><h3 style="margin-top:0">Runbooks</h3><p style="margin:0"><a href="`+html.EscapeString(rc.baseURL())+"/c/"+set.URLToken+`">Nightly export runbook</a> &middot; Restore procedure: see /backup/README.txt</p></div>`)
	case "/admin/export":
		var b strings.Builder
		b.WriteString("id,email,full_name,role\n")
		for i := 1; i <= 40; i++ {
			u := fakeUser(i, d)
			fmt.Fprintf(&b, "%d,%s,%s,%s\n", u.ID, u.Email, u.Name, u.Role)
		}
		rc.w.Header().Set("Content-Disposition", `attachment; filename="users.csv"`)
		if !rc.tryBurn(burnCSV, "admin-export", "text/csv", "id,uuid,email,full_name,role,department,last_login,last_ip,session_id\n", "") {
			rc.send(200, "admin-export", "text/csv", b.String())
		}
	default:
		rc.html(200, "dashboard", "Overview", `<div class="crumb">Home / Overview</div><h2>Overview</h2>
<div class="note">Scheduled maintenance: db01 patching Sat 02:00-04:00 UTC (CHG-10388). Nightly export will be skipped that night.</div>
<div class="panel"><h3 style="margin-top:0">Services</h3><table><tr><th>Service</th><th>Host</th><th>Status</th><th>Uptime</th><th>Last check</th></tr>
<tr><td>Portal</td><td>portal01.`+d+`</td><td class="ok">OK</td><td>41d 6h</td><td>2 min ago</td></tr>
<tr><td>PostgreSQL</td><td>db01.`+d+`:5432</td><td class="ok">OK</td><td>113d 2h</td><td>2 min ago</td></tr>
<tr><td>Job queue</td><td>queue01.`+d+`</td><td class="warn">DEGRADED</td><td>9d 21h</td><td>2 min ago</td></tr>
<tr><td>Export bucket</td><td>s3://ops-portal-exports</td><td class="ok">OK</td><td>n/a</td><td>14 min ago</td></tr></table></div>
<div class="panel"><h3 style="margin-top:0">Recent jobs</h3><table><tr><th>Job</th><th>Started (UTC)</th><th>Duration</th><th>Result</th><th>Run as</th></tr>
<tr><td>nightly-export</td><td>02:14:03</td><td>2m 11s</td><td class="ok">success</td><td>`+set.AdminUser+`</td></tr>
<tr><td>user-sync (LDAP)</td><td>01:00:00</td><td>48s</td><td class="ok">success</td><td>svc-sync</td></tr>
<tr><td>cert-renew</td><td>00:30:00</td><td>3s</td><td class="warn">skipped</td><td>svc-certbot</td></tr>
<tr><td>queue-reaper</td><td>00:00:00</td><td>12m 40s</td><td class="warn">timeout</td><td>svc-queue</td></tr></table>
<p style="margin:8px 0 0">Export files: <a href="/backup">/backup</a></p></div>`)
	}
}

func (rc *reqCtx) api(p string) {
	d := rc.srv.cfg.BaitDomain
	switch {
	case p == "/api/v1/auth/login":
		user, pass := credentials(rc.r.Header.Get("Content-Type"), rc.body)
		rc.info.Username, rc.info.Password = user, pass
		rc.tags["login:attempt"] = true
		if rc.r.Method != http.MethodPost || !rc.validLogin(user, pass) {
			rc.json(http.StatusUnauthorized, "api-login", map[string]string{"error": "invalid_credentials"})
			return
		}
		rc.tags["login:success"] = true
		rc.srv.alerts.Once("login|"+rc.ip, fmt.Sprintf("%s logged in to the API with the planted svc-backup credentials", rc.ip))
		rc.json(200, "api-login", map[string]any{"token": rc.canary().APIToken, "token_type": "Bearer", "expires_in": 86400})
	case p == "/api/v1/search":
		q := rc.r.URL.Query().Get("q")
		if strings.ContainsAny(q, `'"`) {
			// A database-flavoured error keeps an injection tool sending payloads.
			rc.json(http.StatusInternalServerError, "api-search-error", map[string]string{"error": "internal_error", "detail": `pq: unterminated quoted string at or near "'" (SQLSTATE 42601)`})
			return
		}
		rc.json(200, "api-search", map[string]any{"query": q, "total": 0, "results": []any{}})
	case !rc.authed():
		rc.w.Header().Set("WWW-Authenticate", `Bearer realm="ops-portal"`)
		rc.json(http.StatusUnauthorized, "api-unauthorized", map[string]string{"error": "unauthorized", "detail": "missing or invalid bearer token"})
	case p == "/api/v1/users":
		rc.tags["authed"] = true
		if rc.tryBurn(burnJSON, "api-users", "application/json", "{\n  \"page\": 1,\n  \"per_page\": 1000000,\n  \"total\": 1000000,\n  \"data\": [\n", "\n  ]\n}\n") {
			return
		}
		page, _ := strconv.Atoi(rc.r.URL.Query().Get("page"))
		page = max(1, min(page, 50))
		users := make([]fakeUserRec, 0, 20)
		for i := (page-1)*20 + 1; i <= page*20; i++ {
			users = append(users, fakeUser(i, d))
		}
		out := map[string]any{"page": page, "per_page": 20, "total": 1000, "data": users}
		if page < 50 {
			out["next"] = fmt.Sprintf("/api/v1/users?page=%d", page+1)
		}
		rc.json(200, "api-users", out)
	case strings.HasPrefix(p, "/api/v1/users/"):
		rc.tags["authed"] = true
		id, err := strconv.Atoi(strings.TrimPrefix(p, "/api/v1/users/"))
		if err != nil || id < 1 || id > 1000 {
			rc.json(404, "api-user", map[string]string{"error": "not_found"})
			return
		}
		rc.json(200, "api-user", fakeUser(id, d))
	case p == "/api/v1/config":
		rc.tags["authed"] = true
		set := rc.canary()
		id, secret := rc.srv.can.AWS(set)
		rc.json(200, "api-config", map[string]any{
			"storage":  map[string]string{"bucket": "ops-portal-exports", "region": "eu-west-1", "access_key_id": id, "secret_access_key": secret},
			"database": map[string]string{"host": "db01." + d, "user": "opsportal", "password": set.DBPassword},
			"runbook":  rc.baseURL() + "/c/" + set.URLToken,
		})
	default:
		rc.json(404, "", map[string]string{"error": "not_found"})
	}
}

func (rc *reqCtx) download() {
	q := rc.r.URL.Query()
	file := q.Get("file")
	if file == "" {
		file = q.Get("path")
	}
	lower := strings.ToLower(file)
	switch {
	case file == "":
		rc.json(400, "download", map[string]string{"error": "file parameter required"})
	case strings.Contains(lower, "passwd"):
		rc.text(200, "download-passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\npostgres:x:113:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\nsvc-backup:x:1001:1001:Nightly export:/home/svc-backup:/bin/bash\nportal:x:1002:1002::/srv/portal:/usr/sbin/nologin\n")
	case strings.Contains(lower, "environ") || strings.Contains(lower, ".env"):
		rc.text(200, "download-env", rc.dotenv())
	case strings.Contains(lower, "shadow") || strings.Contains(lower, "id_rsa") || strings.Contains(lower, "id_ed25519"):
		rc.text(http.StatusForbidden, "download-denied", "open "+sanitize(file)+": permission denied\n")
	case file == "report.pdf":
		rc.send(200, "download-report", "application/pdf", "%PDF-1.4\n% monthly export summary\n")
	default:
		rc.text(404, "download-missing", "open "+sanitize(file)+": no such file or directory\n")
	}
}

// sanitize keeps an echoed value printable and bounded.
func sanitize(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func (rc *reqCtx) diag() {
	set := rc.canary()
	d := rc.srv.cfg.BaitDomain
	rc.html(200, "diag", "Diagnostics", "<div class=\"crumb\">Internal / Diagnostics</div><h2>Diagnostics (legacy)</h2><div class=\"note\">Deprecated. Scheduled for removal (PLAT-1702).</div><pre>host        portal01."+d+"\nbuild       "+buildVersion+"\nruntime     OpenJDK 17.0.9\ndb          db01."+d+":5432/opsportal as opsportal\ndb password "+set.DBPassword+"\nbackup user "+set.AdminUser+" / "+set.AdminPassword+"\nrunbook     "+html.EscapeString(rc.baseURL())+"/c/"+set.URLToken+"</pre>")
}

// --- fake data --------------------------------------------------------------

type fakeUserRec struct {
	ID    int    `json:"id"`
	Email string `json:"email"`
	Name  string `json:"full_name"`
	Role  string `json:"role"`
}

var (
	firstNames = []string{"Alex", "Sam", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Jamie", "Avery", "Quinn", "Dana", "Robin", "Kai", "Noor", "Ira", "Lena", "Tariq", "Mina", "Owen", "Zoe"}
	lastNames  = []string{"Hale", "Brandt", "Okafor", "Lindqvist", "Marsh", "Castell", "Ferro", "Novak", "Idowu", "Stroud", "Vance", "Kimura", "Aldana", "Reyes", "Thorne", "Mbeki", "Sorensen"}
	roles      = []string{"viewer", "viewer", "viewer", "operator", "operator", "auditor", "admin"}
)

// fakeUser returns synthetic person i. Every record is invented.
func fakeUser(i int, domain string) fakeUserRec {
	f := firstNames[(i*7)%len(firstNames)]
	l := lastNames[(i*11)%len(lastNames)]
	return fakeUserRec{
		ID: i, Name: f + " " + l, Role: roles[(i*5)%len(roles)],
		Email: strings.ToLower(f[:1]+"."+l) + strconv.Itoa(i) + "@" + domain,
	}
}

// fakeHash returns a string shaped like a bcrypt hash. It is not a hash of anything.
func fakeHash(i int) string {
	sum := sha256.Sum256([]byte("fake-hash-" + strconv.Itoa(i)))
	const b64 = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, 53)
	for j := range out {
		out[j] = b64[int(sum[j%len(sum)]+byte(j))%len(b64)]
	}
	return "$2b$12$" + string(out)
}

const appJS = `// ops-portal front-end bundle
(function () {
  var API = "/api/v1";
  function get(path) { return fetch(API + path, { credentials: "include" }).then(function (r) { return r.json(); }); }
  window.portal = {
    health: function () { return get("/health"); },
    users: function (page) { return get("/users?page=" + (page || 1)); },
    user: function (id) { return get("/users/" + id); },
    search: function (q) { return get("/search?q=" + encodeURIComponent(q)); },
    config: function () { return get("/config"); },
    // TODO: move report downloads behind the session check
    report: function (name) { window.location = "/download?file=" + encodeURIComponent(name || "report.pdf"); }
  };
  get("/health").catch(function () {});
})();
`

const openAPI = `{
  "openapi": "3.0.3",
  "info": {"title": "{{BRAND}} API", "version": "2024.11.3"},
  "servers": [{"url": "/api/v1"}],
  "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
  "paths": {
    "/health": {"get": {"summary": "Service health", "responses": {"200": {"description": "OK"}}}},
    "/auth/login": {"post": {"summary": "Exchange credentials for a token", "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}}}}, "responses": {"200": {"description": "Token"}, "401": {"description": "Invalid credentials"}}}},
    "/users": {"get": {"summary": "List users", "security": [{"bearer": []}], "parameters": [{"name": "page", "in": "query", "schema": {"type": "integer"}}], "responses": {"200": {"description": "OK"}}}},
    "/users/{id}": {"get": {"summary": "Get one user", "security": [{"bearer": []}], "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}], "responses": {"200": {"description": "OK"}}}},
    "/search": {"get": {"summary": "Search users and assets", "parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}], "responses": {"200": {"description": "OK"}}}},
    "/config": {"get": {"summary": "Runtime configuration (admin)", "security": [{"bearer": []}], "responses": {"200": {"description": "OK"}}}}
  }
}
`

// recordCanaryHits scans text for planted values, writes a canary_hit event and
// alert for each, and returns the tags to add to the triggering event. reqID
// links the hit to its request. skipOwnSession drops a source's own session
// cookie, which is an ordinary logged-in HTTP request rather than a replay.
func (s *Server) recordCanaryHits(text, ip, listener, reqID string, skipOwnSession bool) map[string]bool {
	tags := map[string]bool{}
	for _, hit := range s.can.Scan(text) {
		same := hit.IP == ip || hit.Shared
		if hit.Kind == "session" && same && skipOwnSession {
			continue
		}
		if hit.Kind == "lure_beacon" {
			continue // the dedicated beacon handler records this with the disclosed details
		}
		tags["canary:used"] = true
		if !same {
			tags["canary:pivot"] = true
		}
		var evTags []string
		if reqID != "" {
			evTags = []string{"request:" + reqID}
		}
		issued := hit.IP
		if hit.Shared {
			issued = "" // the operator's real canary is planted for every source
		}
		s.store.Write(&Event{
			Kind: "canary_hit", SrcIP: ip, Listener: listener, Tags: evTags,
			Canary: &CanaryInfo{Kind: hit.Kind, IssuedTo: issued, SameSource: same},
		})
		if same {
			s.alerts.Once("canary|"+hit.Kind+"|"+ip, fmt.Sprintf("%s used the planted %s it harvested here", ip, hit.Kind))
		} else {
			s.alerts.Once("pivot|"+hit.Kind+"|"+hit.IP+"|"+ip, fmt.Sprintf("PIVOT: %s issued to %s was used from %s (second attacker address)", hit.Kind, hit.IP, ip))
		}
	}
	return tags
}
