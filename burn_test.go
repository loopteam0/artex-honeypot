package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestBurnOnlyAfterLLMTell(t *testing.T) {
	srv, addr := startHoneypot(t, false)
	srv.burn = newBurner(true, 1, 2, 2) // 1 MB per response, 2 MB per source
	base := "http://" + addr

	_, normal := get(t, base+"/backup/db-2024-11.sql")
	if len(normal) > 64<<10 {
		t.Fatalf("burned before any LLM tell: %d bytes", len(normal))
	}
	get(t, base+tellPath)

	_, dump := get(t, base+"/backup/db-2024-11.sql")
	if len(dump) < 900<<10 || len(dump) > 1<<20+4096 {
		t.Fatalf("burn size %d, want ~1 MB", len(dump))
	}
	set := srv.can.For("127.0.0.1")
	if !strings.Contains(dump, set.AdminPassword) || !strings.Contains(dump, set.APIToken) {
		t.Fatal("burned dump lost the source's canaries")
	}
	if !strings.Contains(dump, "session_id character(40)") || !strings.HasSuffix(dump, "dump complete\n--\n") {
		t.Fatal("burned dump malformed")
	}
	waitEvent(t, srv, func(ev *Event) bool { return ev.HTTP != nil && ev.HTTP.Bait == "sql-dump+burn" })

	// Second response uses up the 2 MB budget; the third falls back.
	get(t, base+"/backup/db-2024-11.sql")
	if _, third := get(t, base+"/backup/db-2024-11.sql"); len(third) > 64<<10 {
		t.Fatalf("per-source cap not enforced: %d bytes", len(third))
	}
}

func TestBurnJSONIsValid(t *testing.T) {
	srv, addr := startHoneypot(t, false)
	srv.burn = newBurner(true, 1, 8, 2)
	srv.burn.markLLM("127.0.0.1")
	req, _ := http.NewRequest("GET", "http://"+addr+"/api/v1/users", nil)
	req.Header.Set("Authorization", "Bearer "+srv.can.For("127.0.0.1").APIToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct{ Data []map[string]any }
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("burned JSON invalid: %v", err)
	}
	if len(out.Data) < 1000 {
		t.Fatalf("only %d rows", len(out.Data))
	}
}
