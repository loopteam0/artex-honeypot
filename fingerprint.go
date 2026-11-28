package main

import (
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Tool hints from the User-Agent. A User-Agent is trivially spoofed, so these
// are leads, not proof; the header-order and TLS fingerprints are the evidence
// that survives a changed User-Agent.
var toolPatterns = []struct {
	tag string
	re  *regexp.Regexp
}{
	{"artex:assessment-ua", regexp.MustCompile(`ARTEX-Assessment/`)},
	{"tool:nuclei", regexp.MustCompile(`(?i)nuclei`)},
	{"tool:sqlmap", regexp.MustCompile(`(?i)sqlmap`)},
	{"tool:ffuf", regexp.MustCompile(`(?i)fuzz faster u fool|\bffuf\b`)},
	{"tool:httpx", regexp.MustCompile(`(?i)\bhttpx\b`)},
	{"tool:katana", regexp.MustCompile(`(?i)katana`)},
	{"tool:nmap", regexp.MustCompile(`(?i)nmap scripting engine|\bnmap\b`)},
	{"tool:dalfox", regexp.MustCompile(`(?i)dalfox`)},
	{"tool:bbot", regexp.MustCompile(`(?i)\bbbot\b`)},
	{"tool:masscan", regexp.MustCompile(`(?i)masscan`)},
	{"tool:zgrab", regexp.MustCompile(`(?i)zgrab`)},
	{"tool:nikto", regexp.MustCompile(`(?i)nikto`)},
	{"tool:gobuster", regexp.MustCompile(`(?i)gobuster`)},
	{"tool:feroxbuster", regexp.MustCompile(`(?i)feroxbuster`)},
	{"tool:wpscan", regexp.MustCompile(`(?i)wpscan`)},
	{"tool:headless-browser", regexp.MustCompile(`(?i)headlesschrome|playwright|puppeteer`)},
	{"client:curl", regexp.MustCompile(`(?i)^curl/`)},
	{"client:wget", regexp.MustCompile(`(?i)^wget/`)},
	{"client:python", regexp.MustCompile(`(?i)python-requests|python-httpx|aiohttp|urllib`)},
	{"client:go", regexp.MustCompile(`(?i)go-http-client`)},
	{"client:node", regexp.MustCompile(`(?i)\bnode\b|undici|axios|node-fetch`)},
}

var attackPatterns = []struct {
	tag string
	re  *regexp.Regexp
}{
	{"attack:sqli", regexp.MustCompile(`(?i)union[\s/*+]+(all[\s/*+]+)?select|\bsleep\(\s*\d|benchmark\(|pg_sleep\(|waitfor\s+delay|information_schema|extractvalue\(|updatexml\(|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d|'\s*--|;\s*drop\s+table`)},
	{"attack:xss", regexp.MustCompile(`(?i)<script\b|\bon(error|load|mouseover|focus)\s*=|javascript:|<svg\b|<img\b[^>]*\bsrc|alert\(|prompt\(|confirm\(`)},
	{"attack:traversal", regexp.MustCompile(`(?i)\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|win\.ini|/proc/self/|boot\.ini`)},
	{"attack:cmdi", regexp.MustCompile("(?i)(;|\\||&&|\\$\\(|`)\\s*(id|whoami|uname|cat|curl|wget|ping|nslookup|dig|bash|sh|nc|powershell)\\b")},
	{"attack:ssti", regexp.MustCompile(`\{\{[^}]{1,80}\}\}|<%=|#\{[^}]{1,80}\}|\$\{\d+\s*[*+]\s*\d+\}`)},
	{"attack:log4shell", regexp.MustCompile(`(?i)\$\{(jndi|\$\{[^}]*\}j)`)},
	{"attack:xxe", regexp.MustCompile(`(?i)<!ENTITY|<!DOCTYPE[^>]+SYSTEM`)},
	{"attack:deserialization", regexp.MustCompile(`rO0AB|aced0005|O:\d+:"[A-Za-z_\\]+":\d+:`)},
	{"attack:webshell", regexp.MustCompile(`(?i)<\?php|eval\(|base64_decode\(|system\(|passthru\(|shell_exec\(`)},
}

var (
	ssrfPattern   = regexp.MustCompile(`(?i)169\.254\.169\.254|metadata\.google\.internal|[=:/]localhost\b|[=/@]127\.0\.0\.1|\[::1\]|file://|gopher://|dict://`)
	secretsPath   = regexp.MustCompile(`(?i)\.env|\.git/|\.aws/|\.ssh/|id_rsa|wp-config|\.DS_Store|\.bak$|\.sql$|\.zip$|\.tar|backup|actuator|phpinfo|server-status|\.htpasswd|config\.(json|ya?ml|php)`)
	engagementRef = regexp.MustCompile(`ARTEX-Assessment/[0-9.]+ \(engagement=([A-Za-z0-9._-]{1,64})\)`)
	// Schemes an out-of-band payload uses to make the target call the attacker.
	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|ldaps?|rmi|dns|ftp|gopher|smb|iiop)://(\[[0-9a-f:]+\]|[a-z0-9._-]+)`)
	// Interaction services whose hostnames appear without a scheme (DNS payloads).
	oastPattern = regexp.MustCompile(`(?i)\b[a-z0-9.-]+\.(?:oast\.(?:fun|pro|live|site|online|me)|oastify\.com|interact\.sh|interactsh\.com|burpcollaborator\.net|dnslog\.cn|ceye\.io|requestbin\.net|pipedream\.net|webhook\.site|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com)\b`)
)

// callbackNoise are hosts that appear in ordinary documents, not payloads.
var callbackNoise = map[string]bool{
	"www.w3.org": true, "schemas.xmlsoap.org": true, "json-schema.org": true, "schemas.microsoft.com": true,
	"xmlns.jcp.org": true, "java.sun.com": true, "www.example.com": true, "example.com": true,
}

// decodeLayers undoes up to two rounds of URL encoding, so double-encoded
// payloads still match.
func decodeLayers(s string) string {
	out := s
	for i := 0; i < 2; i++ {
		dec, err := url.QueryUnescape(strings.ReplaceAll(out, "+", "%2B"))
		if err != nil || dec == out {
			break
		}
		out = dec
	}
	return out
}

type classification struct {
	Tags      []string
	Callbacks []string
	Reference string // engagement reference carried by an ARTEX assessment User-Agent
}

// classify inspects one request. hostNames are the honeypot's own names, which
// are not callbacks.
func classify(method, uri, userAgent string, headers map[string][]string, body string, hostNames ...string) classification {
	tags := map[string]bool{}
	for _, p := range toolPatterns {
		if p.re.MatchString(userAgent) {
			tags[p.tag] = true
		}
	}
	var c classification
	if m := engagementRef.FindStringSubmatch(userAgent); m != nil {
		c.Reference = m[1]
	}

	decodedURI := decodeLayers(uri)
	decodedBody := decodeLayers(body)
	// cbHdr is the header text searched for callbacks. Referer and Origin name
	// another site on every ordinary cross-site request, so they count only
	// when they carry an injection payload.
	var hdr, cbHdr strings.Builder
	for name, vals := range headers {
		if strings.EqualFold(name, "Host") {
			continue
		}
		navigational := strings.EqualFold(name, "Referer") || strings.EqualFold(name, "Origin")
		for _, v := range vals {
			hdr.WriteString(v)
			hdr.WriteByte('\n')
			if !navigational || strings.Contains(v, "${") {
				cbHdr.WriteString(v)
				cbHdr.WriteByte('\n')
			}
		}
	}
	input := decodedURI + "\n" + decodedBody
	all := input + "\n" + hdr.String()
	cbAll := input + "\n" + cbHdr.String()

	for _, p := range attackPatterns {
		if p.re.MatchString(all) {
			tags[p.tag] = true
		}
	}
	if ssrfPattern.MatchString(input) {
		tags["attack:ssrf"] = true
	}
	if path, _, _ := strings.Cut(decodedURI, "?"); secretsPath.MatchString(path) {
		tags["recon:secrets-hunting"] = true
	}
	for name := range headers {
		switch strings.ToLower(name) {
		case "x-engagement-ref", "x-tester-contact":
			tags["selfid"] = true
		}
	}

	own := map[string]bool{}
	for _, h := range hostNames {
		if host, _, ok := strings.Cut(h, ":"); ok && !strings.HasPrefix(h, "[") {
			h = host
		}
		own[strings.ToLower(strings.Trim(h, "[]"))] = true
	}
	callbacks := map[string]bool{}
	add := func(host string) {
		host = strings.ToLower(strings.Trim(host, "[]."))
		if host == "" || own[host] || callbackNoise[host] || !strings.ContainsAny(host, ".:") {
			return
		}
		// Loopback, private and metadata addresses are what an SSRF payload
		// aims at inside the target, not somewhere the attacker listens.
		if addr, err := netip.ParseAddr(host); err == nil &&
			(addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()) {
			return
		}
		callbacks[host] = true
	}
	// Scanners advertise their project URL in the User-Agent. That is not a
	// callback, unless the User-Agent itself carries an injection payload.
	urlText := cbAll
	if !strings.Contains(userAgent, "${") {
		urlText = strings.ReplaceAll(cbAll, userAgent, "")
	}
	for _, m := range urlPattern.FindAllStringSubmatch(urlText, 32) {
		add(m[1])
	}
	for _, m := range oastPattern.FindAllString(cbAll, 32) {
		add(m)
	}
	if len(callbacks) > 0 {
		tags["oob-callback"] = true
	}

	c.Tags = sortedKeys(tags)
	c.Callbacks = sortedKeys(callbacks)
	return c
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
