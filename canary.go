package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Canaries hands every source address its own set of fake credentials. The
// values are derived from a local secret and the address, so a credential that
// later turns up anywhere (another request, another host, a paste, a log of a
// real system) identifies the source it was given to.
type Canaries struct {
	secret []byte
	store  *Store
	cfg    *Config

	mu      sync.Mutex
	byToken map[string]canaryRef
	issued  map[string]bool
}

type canaryRef struct {
	Kind   string
	IP     string
	Shared bool // the operator's real canary, planted for every source: no single issuer
}

// CanarySet is everything planted for one source.
type CanarySet struct {
	AWSKeyID      string
	AWSSecret     string
	APIToken      string
	DBPassword    string
	AdminUser     string
	AdminPassword string
	GitToken      string
	URLToken      string
	Session       string
	BeaconToken   string // counter-intelligence lure: the self-registration path, /r/<token>
}

const (
	alnum  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	// maxCanarySources bounds memory if the honeypot is sprayed from many addresses.
	maxCanarySources = 200000
)

// canaryPattern finds every shape a planted value can take in client input.
var canaryPattern = regexp.MustCompile(`AKIA[A-Z2-7]{16}|mop_live_[0-9a-f]{32}|Mp-[A-Za-z0-9]{16}|Pg-[A-Za-z0-9]{16}|ghp_[A-Za-z0-9]{36}|/c/[0-9a-f]{20}|/r/[0-9a-f]{24}|ms_[0-9a-f]{32}|[A-Za-z0-9]{40}`)

func loadOrCreateSecret(dir string) ([]byte, error) {
	if v := os.Getenv("HONEYPOT_SECRET"); v != "" {
		return []byte(v), nil
	}
	path := filepath.Join(dir, "secret.key")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	enc := []byte(hex.EncodeToString(b))
	if err := os.WriteFile(path, enc, 0o600); err != nil {
		return nil, err
	}
	return enc, nil
}

func NewCanaries(secret []byte, store *Store, cfg *Config) *Canaries {
	return &Canaries{secret: secret, store: store, cfg: cfg, byToken: map[string]canaryRef{}, issued: map[string]bool{}}
}

func (c *Canaries) derive(ip, kind, alphabet string, n int) string {
	out := make([]byte, 0, n)
	for block := 0; len(out) < n; block++ {
		m := hmac.New(sha256.New, c.secret)
		m.Write([]byte(kind + "\x00" + ip + "\x00" + string(rune('a'+block))))
		for _, b := range m.Sum(nil) {
			if len(out) < n {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return string(out)
}

func (c *Canaries) set(ip string) CanarySet {
	set := CanarySet{
		AWSKeyID:      "AKIA" + c.derive(ip, "aws-id", base32, 16),
		AWSSecret:     c.derive(ip, "aws-secret", alnum, 40),
		APIToken:      "mop_live_" + c.derive(ip, "api", "0123456789abcdef", 32),
		DBPassword:    "Pg-" + c.derive(ip, "db", alnum, 16),
		AdminUser:     "svc-backup",
		AdminPassword: "Mp-" + c.derive(ip, "admin", alnum, 16),
		GitToken:      "ghp_" + c.derive(ip, "git", alnum, 36),
		URLToken:      c.derive(ip, "url", "0123456789abcdef", 20),
		Session:       "ms_" + c.derive(ip, "session", "0123456789abcdef", 32),
		BeaconToken:   c.derive(ip, "beacon", "0123456789abcdef", 24),
	}
	return set
}

func (s CanarySet) tokens() map[string]string {
	return map[string]string{
		"aws_key_id":     s.AWSKeyID,
		"aws_secret":     s.AWSSecret,
		"api_token":      s.APIToken,
		"db_password":    s.DBPassword,
		"admin_password": s.AdminPassword,
		"git_token":      s.GitToken,
		"canary_url":     "/c/" + s.URLToken,
		"session":        s.Session,
		"lure_beacon":    "/r/" + s.BeaconToken,
	}
}

// For returns the canary set of ip, recording the issue the first time.
func (c *Canaries) For(ip string) CanarySet {
	set := c.set(ip)
	if c.register(ip, set) {
		c.store.Write(&Event{Kind: "canary_issue", SrcIP: ip, Canary: &CanaryInfo{IssuedTo: ip, SameSource: true, Set: set.tokens()}})
	}
	return set
}

func (c *Canaries) register(ip string, set CanarySet) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.issued[ip] || len(c.issued) >= maxCanarySources {
		return false
	}
	c.issued[ip] = true
	for kind, tok := range set.tokens() {
		c.byToken[tok] = canaryRef{Kind: kind, IP: ip}
	}
	return true
}

// Replay rebuilds the token index from earlier logs so canaries issued before a
// restart are still recognised.
func (c *Canaries) Replay(dir string) (int, error) {
	n := 0
	err := readEvents(dir, func(ev *Event) {
		if ev.Kind == "canary_issue" && ev.SrcIP != "" && c.register(ev.SrcIP, c.set(ev.SrcIP)) {
			n++
		}
	})
	return n, err
}

// Scan returns the planted values that appear in text.
func (c *Canaries) Scan(text string) []canaryRef {
	var hits []canaryRef
	// The operator's real AWS canary is matched literally: a real secret can
	// contain "/" and "+", which canaryPattern does not cover, and it is not
	// registered per source.
	if id := c.cfg.RealAWSKeyID; id != "" && strings.Contains(text, id) {
		hits = append(hits, canaryRef{Kind: "aws_key_id", Shared: true})
	}
	if sec := c.cfg.RealAWSSecret; sec != "" && strings.Contains(text, sec) {
		hits = append(hits, canaryRef{Kind: "aws_secret", Shared: true})
	}
	candidates := canaryPattern.FindAllString(text, 512)
	if len(candidates) == 0 {
		return hits
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	for _, cand := range candidates {
		if ref, ok := c.byToken[cand]; ok && !seen[cand] {
			seen[cand] = true
			hits = append(hits, ref)
		}
	}
	return hits
}

// Lookup returns the token value for a hit, for reporting.
func (c *Canaries) Lookup(token string) (canaryRef, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ref, ok := c.byToken[token]
	return ref, ok
}

// AWS returns the key pair to plant: the operator's real canary token when one
// is configured, else the per-source look-alike.
func (c *Canaries) AWS(set CanarySet) (id, secret string) {
	if c.cfg.RealAWSKeyID != "" && c.cfg.RealAWSSecret != "" {
		return c.cfg.RealAWSKeyID, c.cfg.RealAWSSecret
	}
	return set.AWSKeyID, set.AWSSecret
}

// basicAuth decodes an Authorization: Basic value.
func basicAuth(header string) (user, pass string, err error) {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", errors.New("not basic")
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", err
	}
	user, pass, _ = strings.Cut(string(dec), ":")
	return user, pass, nil
}
