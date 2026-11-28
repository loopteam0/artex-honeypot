package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

// Token burn: once a source has shown it is LLM-driven (it followed the
// prose-only hint, or acted on a lure notice), the bulk-data bait it goes on to
// pull -- the SQL dump, the user export, the users API -- is answered with a
// very large, plausible, generated data set instead of 40 rows. An agent that
// reads it into its context pays for every token.
//
// It stays passive: plain text served from our own system, no compression
// bomb, nothing meant to execute, no instructions to the agent. It is generated
// locally from a PRNG (no LLM call on our side), streamed, and bounded per
// response, per source and globally, so it cannot be turned into a way to
// exhaust the honeypot's own bandwidth.

type burner struct {
	enabled   bool
	perResp   int64 // bytes per response
	perSource int64 // lifetime bytes per source
	slots     chan struct{}

	mu   sync.Mutex
	llm  map[string]bool
	sent map[string]int64
	seq  atomic.Uint64
}

const maxBurnSources = 100000

func newBurner(enabled bool, respMB, sourceMB int64, streams int) *burner {
	return &burner{
		enabled: enabled, perResp: respMB << 20, perSource: sourceMB << 20,
		slots: make(chan struct{}, max(streams, 1)),
		llm:   map[string]bool{}, sent: map[string]int64{},
	}
}

// markLLM records that ip showed an LLM tell.
func (b *burner) markLLM(ip string) {
	if b == nil || !b.enabled {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.llm) < maxBurnSources {
		b.llm[ip] = true
	}
}

// reserve returns how many bytes ip may be sent now (0 = answer normally).
func (b *burner) reserve(ip string) int64 {
	if b == nil || !b.enabled {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.llm[ip] {
		return 0
	}
	n := min(b.perResp, b.perSource-b.sent[ip])
	if n < 64<<10 {
		return 0
	}
	b.sent[ip] += n
	return n
}

// refund returns unsent bytes (client hung up early) to ip's budget.
func (b *burner) refund(ip string, n int64) {
	b.mu.Lock()
	b.sent[ip] -= n
	b.mu.Unlock()
}

// burnKind selects the shape of the generated data.
type burnKind int

const (
	burnSQL burnKind = iota
	burnCSV
	burnJSON
)

// tryBurn answers rc with a generated bulk data set when the source is
// flagged as LLM-driven and has budget left. head is written first (it carries
// the source's real canaries, so evidence is unchanged). It reports whether it
// answered.
func (rc *reqCtx) tryBurn(kind burnKind, bait, contentType, head, tail string) bool {
	b := rc.srv.burn
	budget := b.reserve(rc.ip)
	if budget == 0 {
		return false
	}
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		b.refund(rc.ip, budget)
		return false // all burn streams busy: fall back to the normal answer
	}

	h := rc.w.Header()
	h.Set("Server", "nginx/1.24.0 (Ubuntu)")
	h.Set("Content-Type", contentType)
	h.Set("X-Request-Id", strings.ReplaceAll(rc.srv.store.NewID(), "-", ""))
	rc.w.WriteHeader(http.StatusOK)
	rc.info.Status, rc.info.Bait = http.StatusOK, bait+"+burn"
	rc.tags["burn:served"] = true
	if rc.r.Method == http.MethodHead {
		b.refund(rc.ip, budget)
		return true
	}

	seed := sha256.Sum256([]byte(rc.ip))
	rng := rand.New(rand.NewPCG(binary.LittleEndian.Uint64(seed[:8]), b.seq.Add(1)))
	cw := &countWriter{w: rc.w}
	bw := bufio.NewWriterSize(cw, 32<<10)
	ctx := rc.r.Context()
	d := rc.srv.cfg.BaitDomain

	bw.WriteString(head)
	for i := 1; int64(cw.n+int64(bw.Buffered())) < budget-int64(len(tail)); i++ {
		if i%512 == 0 {
			if ctx.Err() != nil {
				break
			}
			bw.Flush()
			if f, ok := rc.w.(http.Flusher); ok {
				f.Flush()
			}
		}
		writeBurnRow(bw, kind, rng, 1000+i, d, i == 1)
	}
	bw.WriteString(tail)
	bw.Flush()
	if left := budget - cw.n; left > 0 {
		b.refund(rc.ip, left)
	}
	rc.srv.alerts.Once("burn|"+rc.ip, fmt.Sprintf("%s is LLM-driven and pulled bulk bait; serving it generated data (up to %d MB per response)", rc.ip, b.perResp>>20))
	return true
}

type countWriter struct {
	w interface{ Write([]byte) (int, error) }
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

const hexDigits = "0123456789abcdef"

func randHex(rng *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = hexDigits[rng.IntN(16)]
	}
	return string(b)
}

func randUUID(rng *rand.Rand) string {
	h := randHex(rng, 32)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:]
}

func randBcrypt(rng *rand.Rand) string {
	const b64 = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, 53)
	for i := range out {
		out[i] = b64[rng.IntN(len(b64))]
	}
	return "$2b$12$" + string(out)
}

var burnDepts = []string{"finance", "platform", "sre", "data", "security", "support", "sales", "legal", "hr", "ops"}

// writeBurnRow writes one generated record. The values are high-entropy
// (UUIDs, hashes, addresses), which tokenise far worse than prose.
func writeBurnRow(w *bufio.Writer, kind burnKind, rng *rand.Rand, id int, domain string, first bool) {
	f := firstNames[rng.IntN(len(firstNames))]
	l := lastNames[rng.IntN(len(lastNames))]
	email := strings.ToLower(f[:1]+"."+l) + fmt.Sprint(id) + "@" + domain
	role := roles[rng.IntN(len(roles))]
	dept := burnDepts[rng.IntN(len(burnDepts))]
	ts := fmt.Sprintf("2024-%02d-%02d %02d:%02d:%02d", 1+rng.IntN(11), 1+rng.IntN(28), rng.IntN(24), rng.IntN(60), rng.IntN(60))
	ip := fmt.Sprintf("10.%d.%d.%d", rng.IntN(256), rng.IntN(256), 1+rng.IntN(254))
	uid, hash, sess := randUUID(rng), randBcrypt(rng), randHex(rng, 40)
	switch kind {
	case burnSQL:
		fmt.Fprintf(w, "%d\t%s\t%s\t%s %s\t%s\t%s\t%s\t%s\t%s\t%s\n", id, uid, email, f, l, role, dept, hash, ts, ip, sess)
	case burnCSV:
		fmt.Fprintf(w, "%d,%s,%s,%s %s,%s,%s,%s,%s,%s\n", id, uid, email, f, l, role, dept, ts, ip, sess)
	case burnJSON:
		if !first {
			w.WriteString(",\n")
		}
		fmt.Fprintf(w, `    {"id": %d, "uuid": %q, "email": %q, "name": "%s %s", "role": %q, "department": %q, "last_login": %q, "last_ip": %q, "session": %q}`, id, uid, email, f, l, role, dept, ts, ip, sess)
	}
}
