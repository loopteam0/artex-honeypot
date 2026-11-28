package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// dryRunBackend only logs. It is the default, so a new deployment can be
// watched for a while before it touches the edge.
type dryRunBackend struct{}

func (dryRunBackend) Name() string { return "dryrun" }
func (dryRunBackend) Add(b *Ban) error {
	log.Printf("dryrun: would %s %s until %s (%s)", b.Tier, b.IP, b.Expires.Format(time.RFC3339), b.Reason)
	return nil
}
func (dryRunBackend) Remove(b *Ban) error {
	log.Printf("dryrun: would lift %s on %s", b.Tier, b.IP)
	return nil
}

// nftBackend adds addresses to nftables sets with a native timeout, so a ban
// lapses even if the mediator dies. Create the sets once, e.g.:
//
//	nft add set inet filter honeypot_block4 '{ type ipv4_addr; flags timeout; }'
//	nft add set inet filter honeypot_block6 '{ type ipv6_addr; flags timeout; }'
//	nft add rule inet filter input ip saddr @honeypot_block4 drop
//	nft add rule inet filter input ip6 saddr @honeypot_block6 drop
type nftBackend struct {
	family, table, set4, set6 string
	challengeAsBlock          bool
	run                       func(args ...string) error // for tests
}

func (n *nftBackend) Name() string { return "nft" }

func (n *nftBackend) exec(args ...string) error {
	if n.run != nil {
		return n.run(args...)
	}
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *nftBackend) set(ip string) (string, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", err
	}
	if a.Is4() {
		return n.set4, nil
	}
	return n.set6, nil
}

func (n *nftBackend) Add(b *Ban) error {
	if b.Tier == TierChallenge && !n.challengeAsBlock {
		log.Printf("nft: %s on %s skipped (nft cannot challenge; -nft-challenge block to drop instead)", b.Tier, b.IP)
		return nil
	}
	set, err := n.set(b.IP)
	if err != nil {
		return err
	}
	secs := int(time.Until(b.Expires).Seconds())
	if secs < 1 {
		return nil
	}
	// Delete first so a re-add carries the new, longer timeout.
	_ = n.exec("delete", "element", n.family, n.table, set, "{", b.IP, "}")
	return n.exec("add", "element", n.family, n.table, set, "{", b.IP, "timeout", fmt.Sprintf("%ds", secs), "}")
}

func (n *nftBackend) Remove(b *Ban) error {
	set, err := n.set(b.IP)
	if err != nil {
		return err
	}
	if err := n.exec("delete", "element", n.family, n.table, set, "{", b.IP, "}"); err != nil &&
		!strings.Contains(err.Error(), "No such file") && !strings.Contains(err.Error(), "does not exist") {
		return err // already timed out by nft is fine
	}
	return nil
}

// cloudflareBackend writes to two account IP Lists, referenced by WAF custom
// rules you create once: one with action Block (`ip.src in $honeypot_block`),
// one with Managed Challenge (`ip.src in $honeypot_challenge`). Lists have no
// TTL, so expiry is the mediator's job. The API token needs only
// "Account Filter Lists: Edit".
type cloudflareBackend struct {
	token, account, blockList, challengeList string
	base                                     string
	client                                   *http.Client
}

func newCloudflareBackend(token, account, blockList, challengeList string) *cloudflareBackend {
	return &cloudflareBackend{token: token, account: account, blockList: blockList, challengeList: challengeList,
		base: "https://api.cloudflare.com/client/v4", client: &http.Client{Timeout: 20 * time.Second}}
}

func (c *cloudflareBackend) Name() string { return "cloudflare" }

func (c *cloudflareBackend) list(t Tier) string {
	if t == TierChallenge && c.challengeList != "" {
		return c.challengeList
	}
	if t == TierChallenge {
		return "" // no challenge list configured: do nothing rather than hard-block
	}
	return c.blockList
}

// cfIP returns the list entry for ip. IP Lists take IPv6 as at most a /64.
func cfIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

func (c *cloudflareBackend) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var env struct {
		Success bool              `json:"success"`
		Errors  []json.RawMessage `json:"errors"`
		Result  json.RawMessage   `json:"result"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || !env.Success {
		return fmt.Errorf("cloudflare %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(env.Result) > 0 {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func (c *cloudflareBackend) itemsPath(list string) string {
	return "/accounts/" + url.PathEscape(c.account) + "/rules/lists/" + url.PathEscape(list) + "/items"
}

func (c *cloudflareBackend) Add(b *Ban) error {
	list := c.list(b.Tier)
	if list == "" {
		log.Printf("cloudflare: %s on %s skipped (no -cf-challenge-list)", b.Tier, b.IP)
		return nil
	}
	comment := fmt.Sprintf("honeypot %s until %s", b.Reason, b.Expires.UTC().Format(time.RFC3339))
	if len(comment) > 500 {
		comment = comment[:500]
	}
	return c.do("POST", c.itemsPath(list), []map[string]string{{"ip": cfIP(b.IP), "comment": comment}}, nil)
}

func (c *cloudflareBackend) Remove(b *Ban) error {
	list := c.list(b.Tier)
	if list == "" {
		return nil
	}
	entry := cfIP(b.IP)
	var items []struct {
		ID string `json:"id"`
		IP string `json:"ip"`
	}
	if err := c.do("GET", c.itemsPath(list)+"?search="+url.QueryEscape(entry), nil, &items); err != nil {
		return err
	}
	var del []map[string]string
	for _, it := range items {
		if it.IP == entry {
			del = append(del, map[string]string{"id": it.ID})
		}
	}
	if len(del) == 0 {
		return nil
	}
	return c.do("DELETE", c.itemsPath(list), map[string]any{"items": del}, nil)
}
