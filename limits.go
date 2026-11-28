package main

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

// connLimiter bounds concurrent connections globally and per source address, so
// one source holding idle keep-alive sockets cannot blind the honeypot to
// everyone else. Exempt addresses (trusted proxies, whose peer address stands for
// many clients) count only against the global cap.
type connLimiter struct {
	mu     sync.Mutex
	total  int
	max    int
	perIP  int
	byIP   map[string]int
	exempt func(string) bool
}

func newConnLimiter(max, perIP int, exempt func(string) bool) *connLimiter {
	return &connLimiter{max: max, perIP: perIP, byIP: map[string]int{}, exempt: exempt}
}

// acquire reserves a slot for ip; release must follow a true result.
func (l *connLimiter) acquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max > 0 && l.total >= l.max {
		return false
	}
	limited := l.perIP > 0 && (l.exempt == nil || !l.exempt(ip))
	if limited && l.byIP[ip] >= l.perIP {
		return false
	}
	l.total++
	l.byIP[ip]++
	return true
}

func (l *connLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.byIP[ip]--; l.byIP[ip] <= 0 {
		delete(l.byIP, ip)
	}
}

// defaultTrustedProxies applies when -client-ip-header is set without
// -trusted-proxies: loopback and private ranges, where a proxy you run sits.
var defaultTrustedProxies = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}

func parsePrefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("%q: %v", s, err)
			}
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%q: %v", s, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// isTrustedProxy reports whether ip is one of the configured proxies.
func (c *Config) isTrustedProxy(ip string) bool {
	if c.ClientIPHeader == "" {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range c.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// hotSet remembers sources that touched bait, so the adaptive tarpit slows
// them without starving sockets for every first-time probe.
type hotSet struct {
	mu sync.Mutex
	m  map[string]bool
}

const maxHot = 100000

func (h *hotSet) mark(ip string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]bool{}
	}
	if len(h.m) < maxHot {
		h.m[ip] = true
	}
}

func (h *hotSet) has(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m[ip]
}

// heatsUp reports whether a request's tags show the source is working the bait.
func heatsUp(tags map[string]bool) bool {
	for t := range tags {
		if t == "canary:used" || t == "recon:secrets-hunting" || strings.HasPrefix(t, "attack:") || strings.HasPrefix(t, "bait:") {
			return true
		}
	}
	return false
}
