package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

func discardLogger() *log.Logger { return log.New(io.Discard, "", 0) }

// Alerter prints alerts and, when a webhook is configured, posts them. Sending
// is asynchronous and lossy by design: a flood must never stall the listeners.
type Alerter struct {
	url    string
	ch     chan string
	done   chan struct{}
	client *http.Client

	mu   sync.Mutex
	sent map[string]bool
}

func NewAlerter(url string) *Alerter {
	a := &Alerter{url: url, ch: make(chan string, 256), done: make(chan struct{}), client: &http.Client{Timeout: 10 * time.Second}, sent: map[string]bool{}}
	go a.loop()
	return a
}

// Once raises an alert the first time key is seen.
func (a *Alerter) Once(key, text string) {
	a.mu.Lock()
	if a.sent[key] || len(a.sent) > 100000 {
		a.mu.Unlock()
		return
	}
	a.sent[key] = true
	a.mu.Unlock()
	log.Printf("ALERT %s", text)
	if a.url == "" {
		return
	}
	select {
	case a.ch <- text:
	default:
	}
}

func (a *Alerter) loop() {
	defer close(a.done)
	for text := range a.ch {
		body, _ := json.Marshal(map[string]string{"text": "[honeypot] " + text})
		resp, err := a.client.Post(a.url, "application/json", bytes.NewReader(body))
		if err != nil {
			log.Printf("alert webhook: %v", err)
		} else {
			resp.Body.Close()
		}
		time.Sleep(time.Second) // at most one post per second
	}
}

func (a *Alerter) Close() {
	close(a.ch)
	select {
	case <-a.done:
	case <-time.After(5 * time.Second):
	}
}

// Tracker remembers which sources have been seen, for first-contact alerts.
type Tracker struct {
	mu   sync.Mutex
	seen map[string]int
}

func NewTracker() *Tracker { return &Tracker{seen: map[string]int{}} }

// Seen counts a contact from ip and reports whether it is the first.
func (t *Tracker) Seen(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	n, ok := t.seen[ip]
	if !ok && len(t.seen) >= 200000 {
		return false
	}
	t.seen[ip] = n + 1
	return !ok
}
