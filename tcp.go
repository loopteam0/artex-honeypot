package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"time"
)

// tcpSpec is one banner listener: a port that greets like a real service and
// records what the client sends. Nothing is executed and no login succeeds.
type tcpSpec struct {
	Addr  string
	Proto string
}

var tcpBanners = map[string]string{
	"ssh":    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n",
	"ftp":    "220 (vsFTPd 3.0.5)\r\n",
	"smtp":   "220 mail01 ESMTP Postfix (Ubuntu)\r\n",
	"telnet": "\r\nUbuntu 22.04.4 LTS\r\nlogin: ",
	"redis":  "",
	"raw":    "",
}

func parseTCPSpecs(s string) ([]tcpSpec, error) {
	var out []tcpSpec
	for _, part := range splitList(s) {
		addr, proto, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("%q: want addr=proto", part)
		}
		if _, known := tcpBanners[proto]; !known {
			return nil, fmt.Errorf("%q: unknown protocol %q", part, proto)
		}
		out = append(out, tcpSpec{Addr: addr, Proto: proto})
	}
	return out, nil
}

func (s *Server) listenTCP(ctx context.Context, spec tcpSpec) (net.Listener, error) {
	ln, err := net.Listen("tcp", spec.Addr)
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	limit := s.newLimiter()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			peer, _ := splitAddr(c.RemoteAddr())
			if !limit.acquire(peer) {
				c.Close()
				continue
			}
			go func() {
				defer limit.release(peer)
				s.serveTCP(c, spec)
			}()
		}
	}()
	return ln, nil
}

// reply is the canned answer to one client line.
func tcpReply(proto, line string, n int) (resp string, done bool) {
	cmd := strings.ToUpper(strings.TrimSpace(line))
	switch proto {
	case "ftp":
		switch {
		case strings.HasPrefix(cmd, "USER"):
			return "331 Please specify the password.\r\n", false
		case strings.HasPrefix(cmd, "PASS"):
			return "530 Login incorrect.\r\n", false
		case strings.HasPrefix(cmd, "QUIT"):
			return "221 Goodbye.\r\n", true
		}
		return "530 Please login with USER and PASS.\r\n", false
	case "smtp":
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			return "250-mail01\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250 AUTH PLAIN LOGIN\r\n", false
		case strings.HasPrefix(cmd, "AUTH"):
			return "535 5.7.8 Error: authentication failed\r\n", false
		case strings.HasPrefix(cmd, "QUIT"):
			return "221 2.0.0 Bye\r\n", true
		}
		return "530 5.7.0 Authentication required\r\n", false
	case "redis":
		return "-NOAUTH Authentication required.\r\n", false
	case "telnet":
		if n == 1 {
			return "Password: ", false
		}
		return "\r\nLogin incorrect\r\nlogin: ", n >= 6
	case "ssh":
		return "", true // the client's version string is the useful part
	}
	return "", false
}

func (s *Server) serveTCP(c net.Conn, spec tcpSpec) {
	defer c.Close()
	start := time.Now()
	ip, port := splitAddr(c.RemoteAddr())
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if banner := tcpBanners[spec.Proto]; banner != "" {
		_, _ = c.Write([]byte(banner))
	}
	var got []byte
	r := bufio.NewReaderSize(c, 4096)
	for n := 1; n <= 12 && len(got) < 4096; n++ {
		line, err := r.ReadSlice('\n')
		got = append(got, line...)
		if err != nil {
			break
		}
		resp, done := tcpReply(spec.Proto, string(line), n)
		if resp != "" {
			_, _ = c.Write([]byte(resp))
		}
		if done {
			break
		}
	}
	if len(got) > 4096 {
		got = got[:4096]
	}
	cl := classify("", "", "", nil, string(got))
	tags := append([]string{"tcp:" + spec.Proto}, cl.Tags...)
	if len(got) == 0 {
		tags = append(tags, "probe:connect-only")
	}
	// Harvested credentials replayed against FTP/SMTP/Redis/Telnet. SMTP AUTH
	// and similar carry them base64-encoded, so decoded tokens are scanned too.
	id := s.store.NewID()
	listener := spec.Proto + spec.Addr
	for t := range s.recordCanaryHits(tcpScanText(got), ip, listener, id, false) {
		tags = append(tags, t)
	}
	s.store.Write(&Event{
		ID: id, Kind: "tcp", Listener: listener, SrcIP: ip, SrcPort: port, Tags: tags, Callbacks: cl.Callbacks,
		Conn: &ConnInfo{Proto: spec.Proto, Data: quoteBytes(got), Bytes: int64(len(got)), Duration: time.Since(start).Seconds()},
	})
	if s.track.Seen(ip) {
		s.alerts.Once("new|"+ip, fmt.Sprintf("first contact from %s on the %s listener", ip, spec.Proto))
	}
}

// tcpScanText returns the captured bytes plus the base64 decoding of every
// token that decodes cleanly, for canary scanning.
func tcpScanText(got []byte) string {
	var b strings.Builder
	b.Write(got)
	for _, f := range strings.Fields(string(got)) {
		if len(f) < 12 {
			continue
		}
		if dec, err := base64.StdEncoding.DecodeString(f); err == nil {
			b.WriteByte('\n')
			b.Write(bytes.ReplaceAll(dec, []byte{0}, []byte{'\n'})) // AUTH PLAIN: \0user\0pass
		}
	}
	return b.String()
}
