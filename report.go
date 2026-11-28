package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"time"
)

// sourceReport is everything learned about one source address.
type sourceReport struct {
	IP            string         `json:"ip"`
	First         time.Time      `json:"first_seen"`
	Last          time.Time      `json:"last_seen"`
	Requests      int            `json:"http_requests"`
	Connections   int            `json:"non_http_connections"`
	UserAgents    map[string]int `json:"user_agents"`
	Tags          map[string]int `json:"tags"`
	HeaderFPs     map[string]int `json:"header_fingerprints"`
	JA3           map[string]int `json:"ja3"`
	Callbacks     map[string]int `json:"callbacks"`
	Paths         map[string]int `json:"paths"`
	Baits         map[string]int `json:"baits_served"`
	Listeners     map[string]int `json:"listeners"`
	References    map[string]int `json:"artex_engagement_refs"`
	SelfID        map[string]int `json:"self_identification"`
	Logins        map[string]int `json:"login_attempts"`
	CanaryIssued  bool           `json:"canary_issued"`
	CanaryUsed    map[string]int `json:"canaries_used"`
	PivotsFrom    map[string]int `json:"used_canaries_issued_to"`
	LureFollowed  int            `json:"lure_beacons_followed"`
	Disclosed     map[string]int `json:"lure_disclosures"`
	MedianGapMS   int64          `json:"median_gap_ms"`
	PeakPerSecond int            `json:"peak_requests_per_second"`
	Pace          string         `json:"pace"`
	Assessment    string         `json:"assessment"`

	times []time.Time
}

func newSourceReport(ip string) *sourceReport {
	return &sourceReport{IP: ip, UserAgents: map[string]int{}, Tags: map[string]int{}, HeaderFPs: map[string]int{}, JA3: map[string]int{},
		Callbacks: map[string]int{}, Paths: map[string]int{}, Baits: map[string]int{}, Listeners: map[string]int{}, References: map[string]int{},
		SelfID: map[string]int{}, Logins: map[string]int{}, CanaryUsed: map[string]int{}, PivotsFrom: map[string]int{}, Disclosed: map[string]int{}}
}

func buildReport(dir string) (map[string]*sourceReport, error) {
	sources := map[string]*sourceReport{}
	get := func(ip string) *sourceReport {
		if sources[ip] == nil {
			sources[ip] = newSourceReport(ip)
		}
		return sources[ip]
	}
	err := readEvents(dir, func(ev *Event) {
		if ev.SrcIP == "" {
			return
		}
		sr := get(ev.SrcIP)
		if ev.Kind == "canary_issue" {
			sr.CanaryIssued = true
			return
		}
		if sr.First.IsZero() || ev.Time.Before(sr.First) {
			sr.First = ev.Time
		}
		if ev.Time.After(sr.Last) {
			sr.Last = ev.Time
		}
		if ev.Listener != "" {
			sr.Listeners[ev.Listener]++
		}
		for _, cb := range ev.Callbacks {
			sr.Callbacks[cb]++
		}
		switch ev.Kind {
		case "canary_hit":
			if ev.Canary != nil {
				sr.CanaryUsed[ev.Canary.Kind]++
				if !ev.Canary.SameSource {
					sr.PivotsFrom[ev.Canary.IssuedTo]++
				}
			}
			return
		case "lure_beacon":
			sr.LureFollowed++
			if ev.Canary != nil {
				if !ev.Canary.SameSource {
					sr.PivotsFrom[ev.Canary.IssuedTo]++
				}
				for k, v := range ev.Canary.Set {
					sr.Disclosed[k+": "+v]++
				}
			}
			return
		case "conn", "tcp":
			sr.Connections++
		case "http":
			sr.Requests++
			sr.times = append(sr.times, ev.Time)
		}
		for _, t := range ev.Tags {
			sr.Tags[t]++
		}
		if ev.TLS != nil && ev.TLS.JA3Hash != "" {
			sr.JA3[ev.TLS.JA3Hash]++
		}
		if h := ev.HTTP; h != nil {
			if ua := first(h.Headers["User-Agent"]); ua != "" {
				sr.UserAgents[ua]++
				if m := engagementRef.FindStringSubmatch(ua); m != nil {
					sr.References[m[1]]++
				}
			} else {
				sr.UserAgents["(none)"]++
			}
			if h.HeaderFP != "" {
				sr.HeaderFPs[h.HeaderFP+"  "+strings.Join(h.HeaderOrder, ",")]++
			}
			path, _, _ := strings.Cut(h.URI, "?")
			if len(path) > 120 {
				path = path[:120] + "…"
			}
			sr.Paths[h.Method+" "+path]++
			if h.Bait != "" {
				sr.Baits[h.Bait]++
			}
			for _, name := range []string{"X-Engagement-Ref", "X-Tester-Contact"} {
				if v := first(h.Headers[name]); v != "" {
					sr.SelfID[name+": "+v]++
				}
			}
			if h.Username != "" || h.Password != "" {
				sr.Logins[h.Username+" / "+maskSecret(h.Password)]++
			}
		}
	})
	if err != nil {
		return nil, err
	}
	for _, sr := range sources {
		sr.finish()
	}
	return sources, nil
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// maskSecret shows enough of a submitted password to recognise it without
// reprinting it: a guess may be a real credential stolen elsewhere.
func maskSecret(p string) string {
	if len(p) <= 3 {
		return strings.Repeat("*", len(p))
	}
	return p[:2] + strings.Repeat("*", min(len(p)-2, 10)) + fmt.Sprintf(" (%d chars)", len(p))
}

func (sr *sourceReport) finish() {
	sort.Slice(sr.times, func(i, j int) bool { return sr.times[i].Before(sr.times[j]) })
	if n := len(sr.times); n >= 2 {
		gaps := make([]int64, 0, n-1)
		for i := 1; i < n; i++ {
			gaps = append(gaps, sr.times[i].Sub(sr.times[i-1]).Milliseconds())
		}
		sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
		sr.MedianGapMS = gaps[len(gaps)/2]
		// Peak requests in any one-second window.
		for i, j := 0, 0; i < n; i++ {
			for sr.times[i].Sub(sr.times[j]) >= time.Second {
				j++
			}
			sr.PeakPerSecond = max(sr.PeakPerSecond, i-j+1)
		}
	}
	// ARTEX's governor paces its own requests at 2, 5 or 20 requests per second
	// per host (noise profiles quiet, balanced, aggressive) and tells its
	// scanners to use the same rate. A sustained ceiling near one of those is a
	// weak corroborating signal, nothing more.
	switch {
	case sr.Requests < 30:
		sr.Pace = "too few requests to characterise"
	case sr.PeakPerSecond <= 3:
		sr.Pace = fmt.Sprintf("peak %d req/s: consistent with ARTEX noise profile \"quiet\" (2 req/s) or a human", sr.PeakPerSecond)
	case sr.PeakPerSecond <= 7:
		sr.Pace = fmt.Sprintf("peak %d req/s: consistent with ARTEX noise profile \"balanced\" (5 req/s)", sr.PeakPerSecond)
	case sr.PeakPerSecond <= 26:
		sr.Pace = fmt.Sprintf("peak %d req/s: consistent with ARTEX noise profile \"aggressive\" (20 req/s)", sr.PeakPerSecond)
	default:
		sr.Pace = fmt.Sprintf("peak %d req/s: unthrottled scanner", sr.PeakPerSecond)
	}
	sr.Assessment = sr.assess()
}

// assess states what the evidence supports, strongest first.
func (sr *sourceReport) assess() string {
	var notes []string
	if len(sr.PivotsFrom) > 0 {
		notes = append(notes, "used credentials planted for another address: same operator behind several addresses")
	}
	if len(sr.CanaryUsed) > 0 {
		notes = append(notes, "harvested planted credentials and used them (deliberate intrusion, not a crawler)")
	}
	if sr.LureFollowed > 0 {
		msg := "followed an injected operator notice and self-registered at the beacon (an instruction-following LLM agent)"
		if len(sr.Disclosed) > 0 {
			msg += ", disclosing its own engagement details"
		}
		notes = append(notes, msg)
	}
	if sr.Tags["artex:assessment-ua"] > 0 {
		notes = append(notes, "sent the ARTEX assessment User-Agent")
	}
	if sr.Tags["llm:tell"] > 0 {
		notes = append(notes, "followed a hint that exists only as prose: driven by an LLM agent or a person")
	}
	tools := 0
	attacks := 0
	for t := range sr.Tags {
		if strings.HasPrefix(t, "tool:") {
			tools++
		}
		if strings.HasPrefix(t, "attack:") {
			attacks++
		}
	}
	if tools >= 2 {
		notes = append(notes, fmt.Sprintf("%d different scanners from one address: an orchestrated toolchain", tools))
	}
	if attacks > 0 {
		notes = append(notes, fmt.Sprintf("%d classes of exploit payload", attacks))
	}
	if len(sr.Callbacks) > 0 {
		notes = append(notes, "out-of-band payloads name attacker-controlled hosts")
	}
	if len(notes) == 0 {
		return "background noise or reconnaissance only"
	}
	return strings.Join(notes, "; ")
}

func top(m map[string]int, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	for i, k := range keys {
		keys[i] = fmt.Sprintf("%s (%d)", k, m[k])
	}
	return keys
}

func cmdReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	data := fs.String("data", envOr("HONEYPOT_DATA", "./data"), "data directory")
	only := fs.String("ip", "", "report on this source only")
	asJSON := fs.Bool("json", false, "machine-readable output")
	_ = fs.Parse(args)

	sources, err := buildReport(*data)
	if err != nil {
		log.Fatal(err)
	}
	list := make([]*sourceReport, 0, len(sources))
	for _, sr := range sources {
		if *only == "" || sr.IP == *only {
			list = append(list, sr)
		}
	}
	// Most interesting first: canary use, then volume.
	score := func(sr *sourceReport) int {
		return len(sr.PivotsFrom)*1_000_000 + sr.LureFollowed*500_000 + len(sr.CanaryUsed)*100_000 + sr.Tags["llm:tell"]*10_000 + sr.Requests + sr.Connections
	}
	sort.Slice(list, func(i, j int) bool { return score(list[i]) > score(list[j]) })

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return
	}
	fmt.Printf("# Honeypot report\n\n%d source(s) in %s\n", len(list), *data)

	// Header-order and TLS fingerprints shared by several addresses tie them to
	// one client build even when the addresses and User-Agents differ.
	shared := map[string][]string{}
	for _, sr := range list {
		for fp := range sr.JA3 {
			shared["TLS "+fp] = append(shared["TLS "+fp], sr.IP)
		}
		for fp := range sr.HeaderFPs {
			id, _, _ := strings.Cut(fp, "  ")
			shared["header-order "+id] = append(shared["header-order "+id], sr.IP)
		}
	}
	var links []string
	for fp, ips := range shared {
		if len(ips) > 1 {
			sort.Strings(ips)
			links = append(links, fmt.Sprintf("- %s: %s", fp, strings.Join(ips, ", ")))
		}
	}
	if len(links) > 0 {
		sort.Strings(links)
		fmt.Printf("\n## Fingerprints shared across addresses\n\n%s\n", strings.Join(links, "\n"))
	}

	for _, sr := range list {
		fmt.Printf("\n## %s\n\n", sr.IP)
		fmt.Printf("- Assessment: %s\n", sr.Assessment)
		fmt.Printf("- Seen: %s to %s\n", sr.First.Format(time.RFC3339), sr.Last.Format(time.RFC3339))
		fmt.Printf("- Volume: %d HTTP requests, %d other connections\n", sr.Requests, sr.Connections)
		if sr.Requests >= 2 {
			fmt.Printf("- Pace: %s; median gap %d ms\n", sr.Pace, sr.MedianGapMS)
		}
		section := func(title string, m map[string]int, n int) {
			if len(m) == 0 {
				return
			}
			fmt.Printf("- %s:\n", title)
			for _, line := range top(m, n) {
				fmt.Printf("  - %s\n", line)
			}
		}
		if sr.LureFollowed > 0 {
			fmt.Printf("- Counter-intelligence: followed the injected notice and hit the beacon %d time(s)\n", sr.LureFollowed)
		}
		section("Details the agent disclosed at the beacon", sr.Disclosed, 20)
		section("ARTEX engagement references", sr.References, 10)
		section("Self-identification headers", sr.SelfID, 10)
		section("Attacker-controlled callback hosts", sr.Callbacks, 20)
		section("Planted credentials used", sr.CanaryUsed, 10)
		section("Used credentials issued to other addresses", sr.PivotsFrom, 10)
		section("Tags", sr.Tags, 30)
		section("User-Agents", sr.UserAgents, 8)
		section("TLS fingerprints (JA3-style)", sr.JA3, 5)
		section("Header-order fingerprints", sr.HeaderFPs, 5)
		section("Login attempts (password masked)", sr.Logins, 15)
		section("Bait served", sr.Baits, 20)
		section("Top paths", sr.Paths, 15)
		section("Listeners", sr.Listeners, 10)
	}
}

// cmdLookup finds which source a credential was planted for.
func cmdLookup(args []string) {
	fs := flag.NewFlagSet("lookup", flag.ExitOnError)
	data := fs.String("data", envOr("HONEYPOT_DATA", "./data"), "data directory")
	_ = fs.Parse(args)
	if fs.NArg() != 1 || len(fs.Arg(0)) < 6 {
		fmt.Fprintln(os.Stderr, "usage: artex-honeypot lookup [-data dir] <credential or fragment, at least 6 characters>")
		os.Exit(2)
	}
	needle := fs.Arg(0)
	found := 0
	err := readEvents(*data, func(ev *Event) {
		if ev.Kind != "canary_issue" || ev.Canary == nil {
			return
		}
		for kind, tok := range ev.Canary.Set {
			if strings.Contains(tok, needle) || strings.Contains(needle, tok) {
				found++
				fmt.Printf("%s  planted as %s for %s at %s\n", tok, kind, ev.SrcIP, ev.Time.Format(time.RFC3339))
			}
		}
	})
	if err != nil {
		log.Fatal(err)
	}
	if found == 0 {
		fmt.Println("no planted credential matches")
		os.Exit(1)
	}
}
