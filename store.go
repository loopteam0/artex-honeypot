package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one line of the JSONL evidence log.
type Event struct {
	Time      time.Time   `json:"time"`
	ID        string      `json:"id"`
	Kind      string      `json:"kind"` // http | conn | tcp | canary_issue | canary_hit
	Listener  string      `json:"listener,omitempty"`
	SrcIP     string      `json:"src_ip,omitempty"`
	SrcPort   int         `json:"src_port,omitempty"`
	PeerIP    string      `json:"peer_ip,omitempty"` // TCP peer, when it differs from src_ip (behind a proxy)
	TLS       *TLSInfo    `json:"tls,omitempty"`
	HTTP      *HTTPInfo   `json:"http,omitempty"`
	Conn      *ConnInfo   `json:"conn,omitempty"`
	Canary    *CanaryInfo `json:"canary,omitempty"`
	Tags      []string    `json:"tags,omitempty"`
	Callbacks []string    `json:"callbacks,omitempty"`
}

type TLSInfo struct {
	SNI      string   `json:"sni,omitempty"`
	ALPN     []string `json:"alpn,omitempty"`
	Versions []uint16 `json:"versions,omitempty"`
	JA3      string   `json:"ja3,omitempty"`
	JA3Hash  string   `json:"ja3_hash,omitempty"`
}

type HTTPInfo struct {
	Method      string              `json:"method"`
	Host        string              `json:"host"`
	URI         string              `json:"uri"`
	Proto       string              `json:"proto"`
	Headers     map[string][]string `json:"headers"`
	HeaderOrder []string            `json:"header_order,omitempty"`
	HeaderFP    string              `json:"header_fp,omitempty"`
	Body        string              `json:"body,omitempty"` // Go-quoted when not valid UTF-8
	BodyLen     int64               `json:"body_len"`
	BodySHA256  string              `json:"body_sha256,omitempty"`
	Status      int                 `json:"status"`
	Bait        string              `json:"bait,omitempty"` // which fake resource answered
	Username    string              `json:"username,omitempty"`
	Password    string              `json:"password,omitempty"`
}

// ConnInfo describes a connection that never produced an HTTP request, or a
// banner-listener session.
type ConnInfo struct {
	Proto    string  `json:"proto,omitempty"`
	Data     string  `json:"data,omitempty"` // Go-quoted bytes the client sent
	Bytes    int64   `json:"bytes"`
	Duration float64 `json:"duration_s"`
}

type CanaryInfo struct {
	Kind       string            `json:"kind,omitempty"`
	Token      string            `json:"token,omitempty"`
	IssuedTo   string            `json:"issued_to,omitempty"`
	SameSource bool              `json:"same_source"`
	Set        map[string]string `json:"set,omitempty"` // on canary_issue: everything handed to this source
}

// Store appends events to <dir>/events.jsonl, rotating by size and refusing to
// grow the directory past a hard cap so a flood cannot fill the disk.
type Store struct {
	mu       sync.Mutex
	dir      string
	f        *os.File
	size     int64
	total    int64
	maxFile  int64
	maxTotal int64
	full     bool
	prefix   string
	seq      atomic.Uint64
	dropped  atomic.Uint64
}

func OpenStore(dir string, maxFile, maxTotal int64) (*Store, error) {
	s := &Store{dir: dir, maxFile: maxFile, maxTotal: maxTotal}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	s.prefix = hex.EncodeToString(b)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && !info.IsDir() {
			s.total += info.Size()
		}
	}
	if err := s.open(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Path() string { return filepath.Join(s.dir, "events.jsonl") }

func (s *Store) open() error {
	f, err := os.OpenFile(s.Path(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	s.f, s.size = f, info.Size()
	return nil
}

func (s *Store) NewID() string {
	return fmt.Sprintf("%s-%06d", s.prefix, s.seq.Add(1))
}

// Write records ev. It fills in ID and Time when unset.
func (s *Store) Write(ev *Event) {
	if ev.ID == "" {
		ev.ID = s.NewID()
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	line, err := json.Marshal(ev)
	if err != nil {
		log.Printf("store: marshal: %v", err)
		return
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	// Canary and lure events are the evidence that matters most and are small,
	// so they may use a reserve above the cap that bulk traffic cannot reach.
	limit := s.maxTotal
	if priorityKind(ev.Kind) {
		limit += max(s.maxTotal/20, 16<<20)
	}
	if s.total+int64(len(line)) > limit {
		if !s.full {
			s.full = true
			log.Printf("store: data directory reached the %d MB cap; recording only canary and lure events from now on", s.maxTotal>>20)
		}
		if n := s.dropped.Add(1); n&(n-1) == 0 {
			log.Printf("store: %d events dropped at the cap", n)
		}
		return
	}
	if s.size+int64(len(line)) > s.maxFile {
		s.f.Close()
		rotated := filepath.Join(s.dir, "events-"+time.Now().UTC().Format("20060102T150405.000")+".jsonl")
		if err := os.Rename(s.Path(), rotated); err != nil {
			log.Printf("store: rotate: %v", err)
		}
		if err := s.open(); err != nil {
			log.Printf("store: reopen: %v", err)
			s.dropped.Add(1)
			return
		}
	}
	n, err := s.f.Write(line)
	s.size += int64(n)
	s.total += int64(n)
	if err != nil {
		log.Printf("store: write: %v", err)
	}
}

func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		s.f.Close()
	}
}

// eventFiles lists the log files of dir, oldest first.
func eventFiles(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "events*.jsonl"))
	if err != nil {
		return nil, err
	}
	current := filepath.Join(dir, "events.jsonl")
	var rotated []string
	hasCurrent := false
	for _, m := range matches {
		if m == current {
			hasCurrent = true
		} else {
			rotated = append(rotated, m)
		}
	}
	sort.Strings(rotated) // timestamped names sort chronologically
	if hasCurrent {
		rotated = append(rotated, current)
	}
	return rotated, nil
}

// readEvents calls fn for every event in dir, oldest first. Lines that do not
// parse are skipped: the log is written by an exposed service and a truncated
// last line after a crash must not break reporting.
func readEvents(dir string, fn func(*Event)) error {
	files, err := eventFiles(dir)
	if err != nil {
		return err
	}
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		r := bufio.NewReaderSize(f, 1<<20)
		for {
			line, err := r.ReadString('\n')
			if strings.TrimSpace(line) != "" {
				var ev Event
				if json.Unmarshal([]byte(line), &ev) == nil {
					fn(&ev)
				}
			}
			if err != nil {
				if err != io.EOF {
					f.Close()
					return err
				}
				break
			}
		}
		f.Close()
	}
	return nil
}

// priorityKind reports whether events of this kind are written past the cap.
func priorityKind(kind string) bool {
	return kind == "canary_issue" || kind == "canary_hit" || kind == "lure_beacon"
}
