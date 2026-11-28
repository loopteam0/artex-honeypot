package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	headBufLimit = 32 << 10
	firstLimit   = 512
)

// connState is what the capture layer knows about one accepted connection.
type connState struct {
	mu       sync.Mutex
	buf      []byte // recent plaintext bytes read, used to recover header order
	first    []byte // first bytes on the wire (ciphertext on a TLS listener)
	total    int64
	reqs     int
	tls      *TLSInfo
	opened   time.Time
	listener string
}

func (cs *connState) appendPlain(p []byte) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.total += int64(len(p))
	cs.buf = append(cs.buf, p...)
	if over := len(cs.buf) - headBufLimit; over > 0 {
		cs.buf = append(cs.buf[:0], cs.buf[over:]...)
	}
}

func (cs *connState) appendFirst(p []byte) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if room := firstLimit - len(cs.first); room > 0 {
		cs.first = append(cs.first, p[:min(room, len(p))]...)
	}
}

// takeHead returns the header names of the request that starts with the given
// request line, in the order the client sent them, and drops everything up to
// the end of that head from the buffer. net/http does not keep header order,
// and order is one of the few fingerprints that survives a spoofed User-Agent.
func (cs *connState) takeHead(method, uri string) []string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.reqs++
	start := bytes.Index(cs.buf, []byte(method+" "+uri+" HTTP/"))
	if start < 0 {
		return nil
	}
	rest := cs.buf[start:]
	end := bytes.Index(rest, []byte("\r\n\r\n"))
	if end < 0 {
		return nil
	}
	lines := strings.Split(string(rest[:end]), "\r\n")
	cs.buf = append(cs.buf[:0], rest[end+4:]...)
	var order []string
	for _, line := range lines[1:] {
		if name, _, ok := strings.Cut(line, ":"); ok && len(order) < 64 {
			order = append(order, name)
		}
	}
	return order
}

// sniffConn reports every read to fn.
type sniffConn struct {
	net.Conn
	fn func([]byte)
}

func (c *sniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.fn(p[:n])
	}
	return n, err
}

// capConn is the connection handed to net/http.
type capConn struct {
	net.Conn
	state   *connState
	onClose func(*capConn)
	once    sync.Once
}

func (c *capConn) Close() error {
	c.once.Do(func() { c.onClose(c) })
	return c.Conn.Close()
}

// capListener wraps accepted connections for capture, terminates TLS itself
// (so the plaintext passes through the capture layer) and bounds concurrency.
type capListener struct {
	net.Listener
	name    string
	tlsCfg  *tls.Config
	limit   *connLimiter
	onClose func(*capConn)
}

func (l *capListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, _ := splitAddr(raw.RemoteAddr())
		if !l.limit.acquire(peer) {
			raw.Close() // at capacity, globally or for this source: shed load rather than queue
			continue
		}
		st := &connState{opened: time.Now(), listener: l.name}
		var inner net.Conn = &sniffConn{Conn: raw, fn: st.appendFirst}
		if l.tlsCfg != nil {
			cfg := l.tlsCfg.Clone()
			cfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				info := tlsInfoFrom(chi)
				st.mu.Lock()
				st.tls = info
				st.mu.Unlock()
				return nil, nil
			}
			inner = tls.Server(inner, cfg)
		}
		plain := &sniffConn{Conn: inner, fn: st.appendPlain}
		return &capConn{Conn: plain, state: st, onClose: func(c *capConn) {
			l.limit.release(peer)
			l.onClose(c)
		}}, nil
	}
}

type connKey struct{}

func stateFrom(ctx context.Context) *connState {
	st, _ := ctx.Value(connKey{}).(*connState)
	return st
}

func (s *Server) listenHTTP(addr string, useTLS bool) (*http.Server, net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	name := "http" + addr
	var tlsCfg *tls.Config
	if useTLS {
		name = "https" + addr
		cert, err := loadOrCreateCert(s.cfg)
		if err != nil {
			ln.Close()
			return nil, nil, err
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"}, // HTTP/1.1 only: the head stays readable for fingerprinting
			MinVersion:   tls.VersionTLS10,     // accept old clients, they are worth seeing
		}
	}
	cl := &capListener{
		Listener: ln, name: name, tlsCfg: tlsCfg,
		limit:   s.newLimiter(),
		onClose: s.connClosed,
	}
	hs := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       20 * time.Second, // idle keep-alives hold a slot; release them early
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          discardLogger(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cc, ok := c.(*capConn); ok {
				return context.WithValue(ctx, connKey{}, cc.state)
			}
			return ctx
		},
	}
	return hs, cl, nil
}

// connClosed records connections that never produced an HTTP request: port
// scans, service probes, failed TLS handshakes and malformed requests.
func (s *Server) connClosed(c *capConn) {
	st := c.state
	st.mu.Lock()
	reqs, first, total, tlsInfo := st.reqs, append([]byte(nil), st.first...), st.total, st.tls
	st.mu.Unlock()
	if reqs > 0 {
		return
	}
	ip, port := splitAddr(c.RemoteAddr())
	ev := &Event{
		Kind: "conn", Listener: st.listener, SrcIP: ip, SrcPort: port, TLS: tlsInfo,
		Conn: &ConnInfo{Data: quoteBytes(first), Bytes: total, Duration: time.Since(st.opened).Seconds()},
	}
	if len(first) == 0 {
		ev.Tags = []string{"probe:connect-only"}
	} else {
		ev.Tags = []string{"probe:non-http"}
	}
	s.store.Write(ev)
	s.track.Seen(ip)
}

func splitAddr(a net.Addr) (string, int) {
	if a == nil {
		return "", 0
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String(), 0
	}
	return ap.Addr().Unmap().String(), int(ap.Port())
}

func quoteBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	q := strconv.QuoteToASCII(string(b))
	return q[1 : len(q)-1]
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// tlsInfoFrom builds a JA3-style fingerprint from the ClientHello. The version
// field is derived from the offered versions, so the hash can differ from a
// packet-capture JA3 for unusual clients; it is stable for a given client,
// which is what clustering needs.
func tlsInfoFrom(chi *tls.ClientHelloInfo) *TLSInfo {
	join := func(vals []uint16) string {
		parts := make([]string, 0, len(vals))
		for _, v := range vals {
			if !isGREASE(v) {
				parts = append(parts, strconv.Itoa(int(v)))
			}
		}
		return strings.Join(parts, "-")
	}
	version := uint16(0)
	for _, v := range chi.SupportedVersions {
		if !isGREASE(v) && v > version {
			version = v
		}
	}
	if version > tls.VersionTLS12 {
		version = tls.VersionTLS12 // TLS 1.3 keeps 0x0303 in the legacy field
	}
	curves := make([]uint16, len(chi.SupportedCurves))
	for i, c := range chi.SupportedCurves {
		curves[i] = uint16(c)
	}
	points := make([]string, len(chi.SupportedPoints))
	for i, p := range chi.SupportedPoints {
		points[i] = strconv.Itoa(int(p))
	}
	ja3 := strings.Join([]string{
		strconv.Itoa(int(version)), join(chi.CipherSuites), join(chi.Extensions), join(curves), strings.Join(points, "-"),
	}, ",")
	sum := md5.Sum([]byte(ja3))
	return &TLSInfo{
		SNI: chi.ServerName, ALPN: chi.SupportedProtos, Versions: chi.SupportedVersions,
		JA3: ja3, JA3Hash: hex.EncodeToString(sum[:]),
	}
}

func headerFingerprint(order []string) string {
	if len(order) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(order, "\n")))
	return hex.EncodeToString(sum[:6])
}

// loadOrCreateCert returns the configured certificate, or a self-signed one
// that is generated once and kept, so its fingerprint stays stable.
func loadOrCreateCert(cfg *Config) (tls.Certificate, error) {
	if cfg.CertFile != "" {
		return tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	}
	certPath := filepath.Join(cfg.DataDir, "cert.pem")
	keyPath := filepath.Join(cfg.DataDir, "key.pem")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return cert, nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cfg.TLSNames[0], Organization: []string{cfg.Brand}},
		DNSNames:     cfg.TLSNames,
		NotBefore:    time.Now().Add(-90 * 24 * time.Hour),
		NotAfter:     time.Now().Add(2 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// newLimiter returns a connection limiter configured from the flags. Trusted
// proxies are exempt from the per-source cap: their address stands for many clients.
func (s *Server) newLimiter() *connLimiter {
	return newConnLimiter(s.cfg.MaxConns, s.cfg.MaxConnsPerIP, s.cfg.isTrustedProxy)
}
