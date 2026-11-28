package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBackend struct {
	mu      sync.Mutex
	adds    []string
	removes []string
	fail    bool
}

func (f *fakeBackend) Name() string { return "fake" }
func (f *fakeBackend) Add(b *Ban) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return fmt.Errorf("down")
	}
	f.adds = append(f.adds, string(b.Tier)+" "+b.IP)
	return nil
}
func (f *fakeBackend) Remove(b *Ban) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removes = append(f.removes, string(b.Tier)+" "+b.IP)
	return nil
}

func newTestMediator(t *testing.T, dir string, be Backend, mutate func(*mediatorConfig)) *Mediator {
	t.Helper()
	allow, _ := parsePrefixes(append(append([]string{}, protectedDefaults...), "198.51.100.0/24"))
	cfg := mediatorConfig{DataDir: dir, StatePath: filepath.Join(t.TempDir(), "state.json"), Allow: allow,
		BlockTTL: 24 * time.Hour, ChallengeTTL: 45 * time.Minute, MaxBansPerHour: 20, Cooldown: time.Hour}
	if mutate != nil {
		mutate(&cfg)
	}
	alerts := NewAlerter("")
	t.Cleanup(alerts.Close)
	m, err := NewMediator(cfg, be, alerts)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func writeEvents(t *testing.T, path string, evs ...*Event) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, ev := range evs {
		if ev.Time.IsZero() {
			ev.Time = time.Now().UTC()
		}
		line, _ := json.Marshal(ev)
		f.Write(append(line, '\n'))
	}
}

func TestMediatorDecisions(t *testing.T) {
	m := newTestMediator(t, t.TempDir(), &fakeBackend{}, nil)
	cases := []struct {
		name string
		ev   *Event
		want []string // "tier ip"
	}{
		{"canary pivot bans user and harvester", &Event{Kind: "canary_hit", SrcIP: "203.0.113.5", Canary: &CanaryInfo{Kind: "api_token", IssuedTo: "203.0.113.9"}},
			[]string{"block 203.0.113.5", "block 203.0.113.9"}},
		{"shared real canary bans user only", &Event{Kind: "canary_hit", SrcIP: "203.0.113.5", Canary: &CanaryInfo{Kind: "aws_secret"}},
			[]string{"block 203.0.113.5"}},
		{"lure beacon", &Event{Kind: "lure_beacon", SrcIP: "203.0.113.6"}, []string{"block 203.0.113.6"}},
		{"llm tell challenges", &Event{Kind: "http", SrcIP: "203.0.113.7", Tags: []string{"llm:tell"}}, []string{"challenge 203.0.113.7"}},
		{"oob-callback never bans", &Event{Kind: "http", SrcIP: "203.0.113.8", Tags: []string{"oob-callback", "attack:sqli"}}, nil},
		{"self-identified assessment alerts only", &Event{Kind: "http", SrcIP: "203.0.113.10", Tags: []string{"artex:assessment-ua", "selfid"}}, nil},
	}
	for _, c := range cases {
		ds, _ := m.decide(c.ev)
		var got []string
		for _, d := range ds {
			got = append(got, string(d.Tier)+" "+d.IP)
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestMediatorAllowlistAndStale(t *testing.T) {
	be := &fakeBackend{}
	m := newTestMediator(t, t.TempDir(), be, nil)
	m.handle(&Event{Kind: "canary_hit", SrcIP: "198.51.100.20", Time: time.Now()}) // operator allowlist
	m.handle(&Event{Kind: "canary_hit", SrcIP: "10.0.0.5", Time: time.Now()})      // private
	m.handle(&Event{Kind: "canary_hit", SrcIP: "not-an-ip", Time: time.Now()})
	m.handle(&Event{Kind: "canary_hit", SrcIP: "203.0.113.1", Time: time.Now().Add(-48 * time.Hour)}) // lapsed
	if len(be.adds) != 0 {
		t.Fatalf("protected or stale sources banned: %v", be.adds)
	}
	m.handle(&Event{Kind: "canary_hit", SrcIP: "::ffff:203.0.113.2", Time: time.Now()})
	if len(be.adds) != 1 || be.adds[0] != "block 203.0.113.2" {
		t.Fatalf("mapped v4 not normalised: %v", be.adds)
	}
}

func TestMediatorEscalationAndExpiry(t *testing.T) {
	be := &fakeBackend{}
	m := newTestMediator(t, t.TempDir(), be, nil)
	now := time.Now()
	m.now = func() time.Time { return now }
	m.handle(&Event{Kind: "http", SrcIP: "203.0.113.3", Tags: []string{"llm:tell"}, Time: now})
	m.handle(&Event{Kind: "canary_hit", SrcIP: "203.0.113.3", Time: now})
	if got := m.st.Bans["203.0.113.3"]; got == nil || got.Tier != TierBlock {
		t.Fatalf("not escalated: %+v", got)
	}
	if strings.Join(be.removes, ",") != "challenge 203.0.113.3" {
		t.Fatalf("challenge not lifted on escalation: %v", be.removes)
	}
	now = now.Add(25 * time.Hour)
	m.maintain()
	if len(m.st.Bans) != 0 || be.removes[len(be.removes)-1] != "block 203.0.113.3" {
		t.Fatalf("not expired: %v %v", m.st.Bans, be.removes)
	}
}

func TestMediatorCircuitBreaker(t *testing.T) {
	be := &fakeBackend{}
	m := newTestMediator(t, t.TempDir(), be, func(c *mediatorConfig) { c.MaxBansPerHour = 3 })
	for i := 1; i <= 6; i++ {
		m.handle(&Event{Kind: "canary_hit", SrcIP: fmt.Sprintf("203.0.113.%d", i), Time: time.Now()})
	}
	if len(be.adds) != 3 {
		t.Fatalf("breaker let %d bans through", len(be.adds))
	}
	if !time.Now().Before(m.st.TrippedUntil) {
		t.Fatal("breaker not tripped")
	}
}

func TestMediatorRetriesFailedBackend(t *testing.T) {
	be := &fakeBackend{fail: true}
	m := newTestMediator(t, t.TempDir(), be, nil)
	m.handle(&Event{Kind: "canary_hit", SrcIP: "203.0.113.4", Time: time.Now()})
	if m.st.Bans["203.0.113.4"].Applied {
		t.Fatal("marked applied despite failure")
	}
	be.fail = false
	m.maintain()
	if !m.st.Bans["203.0.113.4"].Applied || len(be.adds) != 1 {
		t.Fatal("not retried")
	}
}

func TestMediatorTailSurvivesRotationAndRestart(t *testing.T) {
	dir := t.TempDir()
	be := &fakeBackend{}
	m := newTestMediator(t, dir, be, nil)
	cur := filepath.Join(dir, "events.jsonl")
	writeEvents(t, cur, &Event{Kind: "canary_hit", SrcIP: "203.0.113.11"})
	m.tick()
	// Rotate as the honeypot does, then keep writing.
	if err := os.Rename(cur, filepath.Join(dir, "events-20261128T000000.000.jsonl")); err != nil {
		t.Fatal(err)
	}
	writeEvents(t, cur, &Event{Kind: "canary_hit", SrcIP: "203.0.113.12"})
	m.tick()
	// A partial line is not consumed until complete.
	f, _ := os.OpenFile(cur, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"kind":"canary_hit","src_ip":"203.0.113.13"`)
	f.Close()
	m.tick()
	if len(be.adds) != 2 {
		t.Fatalf("after rotation: %v", be.adds)
	}
	// Restart from saved state: nothing is reprocessed.
	be2 := &fakeBackend{}
	m2, err := NewMediator(m.cfg, be2, m.alerts)
	if err != nil {
		t.Fatal(err)
	}
	f, _ = os.OpenFile(cur, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`,"time":"` + time.Now().UTC().Format(time.RFC3339Nano) + `"}` + "\n")
	f.Close()
	m2.tick()
	if strings.Join(be2.adds, ",") != "block 203.0.113.13" {
		t.Fatalf("restart reprocessed or missed: %v", be2.adds)
	}
}

func TestNftBackendArgs(t *testing.T) {
	var calls []string
	n := &nftBackend{family: "inet", table: "filter", set4: "b4", set6: "b6", run: func(a ...string) error {
		calls = append(calls, strings.Join(a, " "))
		return nil
	}}
	_ = n.Add(&Ban{IP: "2001:db8::1", Tier: TierBlock, Expires: time.Now().Add(time.Hour)})
	_ = n.Add(&Ban{IP: "203.0.113.1", Tier: TierChallenge, Expires: time.Now().Add(time.Hour)})
	if len(calls) != 2 || !strings.HasPrefix(calls[1], "add element inet filter b6 { 2001:db8::1 timeout ") {
		t.Fatalf("nft calls: %v", calls)
	}
}

func TestCloudflareBackend(t *testing.T) {
	var log []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		log = append(log, r.Method+" "+r.URL.Path+" "+r.URL.RawQuery+" "+string(body))
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(403)
			return
		}
		if r.Method == "GET" {
			fmt.Fprint(w, `{"success":true,"result":[{"id":"i1","ip":"203.0.113.1"},{"id":"i2","ip":"203.0.113.10"}]}`)
			return
		}
		fmt.Fprint(w, `{"success":true,"result":{"operation_id":"op"}}`)
	}))
	defer srv.Close()
	c := newCloudflareBackend("tok", "acct", "blk", "chl")
	c.base = srv.URL
	b := &Ban{IP: "203.0.113.1", Tier: TierBlock, Reason: "canary_hit:api_token", Expires: time.Now().Add(time.Hour)}
	if err := c.Add(b); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log[0], "POST /accounts/acct/rules/lists/blk/items") || !strings.Contains(log[2], `"id":"i1"`) || strings.Contains(log[2], "i2") {
		t.Fatalf("cloudflare calls: %v", log)
	}
	if got := cfIP("2001:db8::1"); got != "2001:db8::/64" {
		t.Fatalf("v6 entry %s", got)
	}
}
