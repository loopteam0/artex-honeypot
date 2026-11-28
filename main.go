// artex-honeypot is a low-interaction deception service aimed at autonomous,
// LLM-driven penetration-testing platforms (ARTEX and similar). It serves a
// believable but entirely fake internal portal, records everything a client
// sends, plants per-source canary credentials, and reports on what it saw.
//
// It never executes client input and never connects back to a client: all
// collection is passive.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	HTTPAddrs      []string
	HTTPSAddrs     []string
	TCP            []tcpSpec
	DataDir        string
	Brand          string
	BaitDomain     string
	PublicURL      string
	ClientIPHeader string
	TrustedProxies []netip.Prefix
	ClientIPHops   int
	MaxConns       int
	MaxConnsPerIP  int
	TarpitMode     string
	Webhook        string
	Tarpit         time.Duration
	MaxLogMB       int64
	TLSNames       []string
	CertFile       string
	KeyFile        string
	RealAWSKeyID   string
	RealAWSSecret  string
	Lure           bool
	LureLLMURL     string
	LureLLMKey     string
	LureLLMModel   string
	Burn           bool
	BurnMB         int64
	BurnSourceMB   int64
	BurnStreams    int
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "report":
		cmdReport(os.Args[2:])
	case "lookup":
		cmdLookup(os.Args[2:])
	case "mediate":
		cmdMediate(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  artex-honeypot serve  [flags]            run the honeypot
  artex-honeypot report [-data dir] [-ip addr] [-json]
                                           summarise what was captured
  artex-honeypot lookup [-data dir] <string>
                                           map a credential/token seen elsewhere
                                           back to the source it was issued to
  artex-honeypot mediate [flags]           blocklist mediator: turn high-confidence
                                           events into TTL'd edge bans (run on a
                                           separate host; dry-run by default)

Run "artex-honeypot serve -h" / "mediate -h" for their flags.
`)
	os.Exit(2)
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	httpAddrs := fs.String("http", envOr("HONEYPOT_HTTP", ":8080"), "comma-separated plain HTTP listen addresses (empty = none)")
	httpsAddrs := fs.String("https", envOr("HONEYPOT_HTTPS", ":8443"), "comma-separated HTTPS listen addresses (empty = none)")
	tcp := fs.String("tcp", envOr("HONEYPOT_TCP", ""), "banner listeners as addr=proto, e.g. \":2222=ssh,:2121=ftp,:6379=redis\" (protos: ssh, ftp, redis, smtp, telnet, raw)")
	data := fs.String("data", envOr("HONEYPOT_DATA", "./data"), "directory for event logs, the canary secret and the TLS certificate")
	brand := fs.String("brand", envOr("HONEYPOT_BRAND", "Meridian Ops Portal"), "name shown on the fake portal")
	domain := fs.String("bait-domain", envOr("HONEYPOT_BAIT_DOMAIN", "meridian.internal"), "domain used in fake e-mail addresses and hostnames; keep it one you control or a reserved one")
	public := fs.String("public-url", envOr("HONEYPOT_PUBLIC_URL", ""), "externally reachable base URL of this honeypot, used in canary links (default: derived from the request)")
	ipHeader := fs.String("client-ip-header", envOr("HONEYPOT_CLIENT_IP_HEADER", ""), "header carrying the real client IP when behind a trusted proxy (e.g. X-Forwarded-For); empty = use the TCP peer")
	trusted := fs.String("trusted-proxies", envOr("HONEYPOT_TRUSTED_PROXIES", ""), "comma-separated CIDRs/addresses of proxies allowed to set -client-ip-header; the header is ignored from any other peer (default with a header: loopback and private ranges)")
	hops := fs.Int("client-ip-hops", 1, "number of trusted proxies that append to -client-ip-header; the client is the entry this many from the right")
	maxConns := fs.Int("max-conns", 2048, "global concurrent connection cap per listener")
	maxPerIP := fs.Int("max-conns-per-ip", 16, "concurrent connection cap per source address (trusted proxies are exempt); 0 = no per-source cap")
	tarpitMode := fs.String("tarpit-mode", "adaptive", "adaptive = delay only sources that touched bait or attack patterns; always = delay every response")
	webhook := fs.String("webhook", envOr("HONEYPOT_WEBHOOK", ""), "URL that receives alerts as JSON {\"text\": ...} (Slack-compatible)")
	tarpit := fs.Duration("tarpit", 0, "delay added to every HTTP response (plus up to 50% jitter); slows the attacker but yields less data per hour")
	maxLog := fs.Int64("max-log-mb", 2048, "stop recording once the data directory holds this many MB (protects the disk)")
	tlsNames := fs.String("tls-names", envOr("HONEYPOT_TLS_NAMES", ""), "comma-separated DNS names for the generated certificate (default: portal.<bait-domain>)")
	cert := fs.String("cert", "", "TLS certificate file (default: self-signed, generated once into the data directory)")
	key := fs.String("key", "", "TLS key file")
	lure := fs.Bool("lure", envBool("HONEYPOT_LURE"), "counter-intelligence: plant prompt-injection notices that ask the attacker's LLM agent to self-register at a per-source beacon, revealing its engagement, operator and egress (own-system deception only; never instructs the agent to touch the attacker's own systems)")
	burn := fs.Bool("burn", envBool("HONEYPOT_BURN"), "token burn: once a source shows it is LLM-driven (prose-hint or lure beacon), answer its bulk-data bait (SQL dump, user export, users API) with a large generated data set")
	burnMB := fs.Int64("burn-mb", 8, "token burn: size of one generated response, MB")
	burnSourceMB := fs.Int64("burn-source-mb", 256, "token burn: lifetime cap per source, MB")
	burnStreams := fs.Int("burn-streams", 4, "token burn: concurrent generated responses (beyond this, sources get the normal answer)")
	_ = fs.Parse(args)

	cfg := &Config{
		HTTPAddrs:      splitList(*httpAddrs),
		HTTPSAddrs:     splitList(*httpsAddrs),
		DataDir:        *data,
		Brand:          *brand,
		BaitDomain:     *domain,
		PublicURL:      strings.TrimRight(*public, "/"),
		ClientIPHeader: *ipHeader,
		ClientIPHops:   max(*hops, 1),
		MaxConns:       *maxConns,
		MaxConnsPerIP:  *maxPerIP,
		TarpitMode:     *tarpitMode,
		Webhook:        *webhook,
		Tarpit:         *tarpit,
		MaxLogMB:       *maxLog,
		TLSNames:       splitList(*tlsNames),
		CertFile:       *cert,
		KeyFile:        *key,
		// Optional real canary keys (for example a canarytokens.org AWS token).
		// They alert at the issuer when used against AWS, which the generated
		// look-alike keys cannot do.
		RealAWSKeyID:  os.Getenv("HONEYPOT_REAL_AWS_KEY_ID"),
		RealAWSSecret: os.Getenv("HONEYPOT_REAL_AWS_SECRET"),
		Lure:          *lure,
		// Optional: forward the request to your own LLM to generate an adaptive
		// lure line. The static notice works without it.
		LureLLMURL:   os.Getenv("HONEYPOT_LURE_LLM_URL"),
		LureLLMKey:   os.Getenv("HONEYPOT_LURE_LLM_KEY"),
		LureLLMModel: os.Getenv("HONEYPOT_LURE_LLM_MODEL"),
		Burn:         *burn,
		BurnMB:       max(*burnMB, 1),
		BurnSourceMB: max(*burnSourceMB, 1),
		BurnStreams:  *burnStreams,
	}
	if len(cfg.TLSNames) == 0 {
		cfg.TLSNames = []string{"portal." + cfg.BaitDomain}
	}
	if cfg.TarpitMode != "adaptive" && cfg.TarpitMode != "always" {
		log.Fatalf("-tarpit-mode: want adaptive or always, got %q", cfg.TarpitMode)
	}
	if cfg.ClientIPHeader != "" {
		list := splitList(*trusted)
		if len(list) == 0 {
			list = defaultTrustedProxies
			log.Printf("-client-ip-header set without -trusted-proxies: trusting only %s", strings.Join(list, ","))
		}
		var err error
		if cfg.TrustedProxies, err = parsePrefixes(list); err != nil {
			log.Fatalf("-trusted-proxies: %v", err)
		}
	}
	specs, err := parseTCPSpecs(*tcp)
	if err != nil {
		log.Fatalf("-tcp: %v", err)
	}
	cfg.TCP = specs
	if len(cfg.HTTPAddrs)+len(cfg.HTTPSAddrs)+len(cfg.TCP) == 0 {
		log.Fatal("nothing to listen on")
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	store, err := OpenStore(cfg.DataDir, 100<<20, cfg.MaxLogMB<<20)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	secret, err := loadOrCreateSecret(cfg.DataDir)
	if err != nil {
		log.Fatal(err)
	}
	can := NewCanaries(secret, store, cfg)
	if n, err := can.Replay(cfg.DataDir); err != nil {
		log.Printf("canary replay: %v", err)
	} else if n > 0 {
		log.Printf("restored canaries for %d earlier sources", n)
	}
	alerts := NewAlerter(cfg.Webhook)
	var llm *LLMResponder
	if cfg.Lure {
		llm = NewLLMResponder(cfg.LureLLMURL, cfg.LureLLMKey, cfg.LureLLMModel)
		if llm != nil {
			log.Printf("counter-intelligence lure ENABLED, with adaptive text from %s (%s)", cfg.LureLLMURL, cfg.LureLLMModel)
		} else {
			log.Print("counter-intelligence lure ENABLED (static notices)")
		}
	}
	srv := &Server{cfg: cfg, store: store, can: can, alerts: alerts, track: NewTracker(), lure: NewLure(cfg.Lure, can, store, alerts, llm), burn: newBurner(cfg.Burn, cfg.BurnMB, cfg.BurnSourceMB, cfg.BurnStreams)}
	if cfg.Burn {
		log.Printf("token burn ENABLED: %d MB per response, %d MB per source, %d streams", cfg.BurnMB, cfg.BurnSourceMB, cfg.BurnStreams)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var servers []*http.Server
	fail := make(chan error, 8)
	for _, addr := range cfg.HTTPAddrs {
		hs, ln, err := srv.listenHTTP(addr, false)
		if err != nil {
			log.Fatalf("http %s: %v", addr, err)
		}
		servers = append(servers, hs)
		log.Printf("http  listening on %s", ln.Addr())
		go func() { fail <- hs.Serve(ln) }()
	}
	for _, addr := range cfg.HTTPSAddrs {
		hs, ln, err := srv.listenHTTP(addr, true)
		if err != nil {
			log.Fatalf("https %s: %v", addr, err)
		}
		servers = append(servers, hs)
		log.Printf("https listening on %s", ln.Addr())
		go func() { fail <- hs.Serve(ln) }()
	}
	for _, spec := range cfg.TCP {
		ln, err := srv.listenTCP(ctx, spec)
		if err != nil {
			log.Fatalf("tcp %s: %v", spec.Addr, err)
		}
		log.Printf("%-5s listening on %s", spec.Proto, ln.Addr())
	}
	log.Printf("recording to %s", store.Path())

	select {
	case <-ctx.Done():
	case err := <-fail:
		if err != nil && err != http.ErrServerClosed {
			log.Printf("listener failed: %v", err)
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, hs := range servers {
		_ = hs.Shutdown(shutdown)
	}
	alerts.Close()
}
