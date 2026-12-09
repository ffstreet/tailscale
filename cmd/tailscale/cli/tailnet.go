// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailnet.go implements the read-only `tailscale tailnet` subcommand family
// (phase 1 of the tailscale-x CLI). It talks directly to the Tailscale
// coordination API (https://api.tailscale.com/api/v2) with an API key, so it
// works on a machine without tailscaled. Scope is read-only on purpose: it
// inspects devices, tailnet-wide DNS settings and the ACL policy.

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/peterbourgon/ff/v3/ffcli"
)

const tailnetAPIBase = "https://api.tailscale.com/api/v2"

// tailnetAPIClient is a minimal read-only client for the Tailscale
// coordination API. Authentication is HTTP Basic with the API key as the
// username and an empty password, as documented at https://tailscale.com/api.
type tailnetAPIClient struct {
	base string // API base URL, no trailing slash
	key  string // API key ("tskey-api-..."); empty means unset
	http *http.Client
}

func newTailnetAPIClient(key string) *tailnetAPIClient {
	if key == "" {
		key = os.Getenv("TS_API_KEY")
	}
	return &tailnetAPIClient{
		base: tailnetAPIBase,
		key:  key,
		http: &http.Client{Timeout: 30 * time.Second},
	}
}

// get issues an authenticated GET against the coordination API and returns
// the response body. Non-200 responses become errors carrying the API's
// "message" field when present.
func (c *tailnetAPIClient) get(ctx context.Context, path string) ([]byte, error) {
	if c.key == "" {
		return nil, errors.New("no Tailscale API key: pass --api-key or set TS_API_KEY")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.key, "")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, tailnetAPIError(resp.StatusCode, body)
	}
	return body, nil
}

type tailnetAPIErrorBody struct {
	Message string `json:"message"`
}

func tailnetAPIError(status int, body []byte) error {
	var m tailnetAPIErrorBody
	_ = json.Unmarshal(body, &m)
	msg := m.Message
	if msg == "" {
		msg = strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
	}
	if status == http.StatusUnauthorized {
		return fmt.Errorf("API key rejected (HTTP 401): %s", msg)
	}
	return fmt.Errorf("HTTP %d from coordination API: %s", status, msg)
}

// tailnetFlags are the flags shared by all tailnet subcommands.
type tailnetFlags struct {
	apiKey  string
	tailnet string
	jsonOut bool
}

func (f *tailnetFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.apiKey, "api-key", "", "Tailscale API key (tskey-api-...); falls back to $TS_API_KEY")
	fs.StringVar(&f.tailnet, "tailnet", "-", "tailnet to operate on: its domain name, or - for the key's own tailnet")
	fs.BoolVar(&f.jsonOut, "json", false, "print the raw API JSON instead of a rendered table")
}

func tailnetCmd() *ffcli.Command {
	return &ffcli.Command{
		Name:       "tailnet",
		ShortUsage: "tailscale tailnet <devices|dns|policy|device|service> [flags]",
		ShortHelp:  "Inspect and manage a tailnet via the coordination API",
		Exec: func(ctx context.Context, args []string) error {
			return flag.ErrHelp
		},
		Subcommands: []*ffcli.Command{
			tailnetDevicesCmd(),
			tailnetDNSCmd(),
			tailnetPolicyCmd(),
			tailnetDeviceCmd(),
			tailnetServiceCmd(),
		},
	}
}

func tailnetDNSCmd() *ffcli.Command {
	return &ffcli.Command{
		Name:       "dns",
		ShortUsage: "tailscale tailnet dns <show> [flags]",
		ShortHelp:  "Show tailnet-wide DNS settings",
		Exec: func(ctx context.Context, args []string) error {
			return flag.ErrHelp
		},
		Subcommands: []*ffcli.Command{
			tailnetDNSShowCmd(),
		},
	}
}

func tailnetPolicyCmd() *ffcli.Command {
	return &ffcli.Command{
		Name:       "policy",
		ShortUsage: "tailscale tailnet policy <show|validate|preview|apply> [flags]",
		ShortHelp:  "Show the tailnet ACL policy",
		Exec: func(ctx context.Context, args []string) error {
			return flag.ErrHelp
		},
		Subcommands: []*ffcli.Command{
			tailnetPolicyShowCmd(),
			tailnetPolicyValidateCmd(),
			tailnetPolicyPreviewCmd(),
			tailnetPolicyApplyCmd(),
		},
	}
}

func tailnetDevicesCmd() *ffcli.Command {
	var f tailnetFlags
	fs := flag.NewFlagSet("tailnet devices", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "devices",
		ShortUsage: "tailscale tailnet devices [--tailnet=<domain>|-, --api-key=<key>, --json]",
		ShortHelp:  "List devices in the tailnet",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			body, err := c.get(ctx, fmt.Sprintf("/tailnet/%s/devices", url.PathEscape(f.tailnet)))
			if err != nil {
				return err
			}
			return renderTailnetDevices(body, f.jsonOut, os.Stdout)
		},
	}
}

type tailnetDevice struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Hostname   string   `json:"hostname"`
	OS         string   `json:"os"`
	User       string   `json:"user"`
	Tags       []string `json:"tags"`
	Addresses  []string `json:"addresses"`
	Authorized bool     `json:"authorized"`
	Online     bool     `json:"online"`
}

type tailnetDevicesResponse struct {
	Devices []tailnetDevice `json:"devices"`
}

func renderTailnetDevices(body []byte, asJSON bool, out io.Writer) error {
	if asJSON {
		return writeRawJSON(body, out)
	}
	var resp tailnetDevicesResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("parsing devices response: %w", err)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	defer tw.Flush()
	fmt.Fprintf(tw, "NAME\tOS\tUSER\tAUTHORIZED\tONLINE\tTAGS\tIPS\n")
	for _, d := range resp.Devices {
		name := d.Name
		if name == "" {
			name = d.Hostname
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			name,
			d.OS,
			d.User,
			yesNo(d.Authorized),
			yesNo(d.Online),
			strings.Join(d.Tags, ","),
			strings.Join(d.Addresses, ","))
	}
	return nil
}

func tailnetDNSShowCmd() *ffcli.Command {
	var f tailnetFlags
	fs := flag.NewFlagSet("tailnet dns show", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "show",
		ShortUsage: "tailscale tailnet dns show [--tailnet=<domain>|-, --api-key=<key>, --json]",
		ShortHelp:  "Show tailnet-wide DNS settings (nameservers, MagicDNS, search paths, split DNS)",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			return runTailnetDNSShow(ctx, c, &f, os.Stdout)
		},
	}
}

// tailnetDNSShow bundles the raw coordination-API responses for the four DNS
// endpoints so --json can print them together.
type tailnetDNSShow struct {
	Nameservers json.RawMessage `json:"nameservers"`
	Preferences json.RawMessage `json:"dnsPreferences"`
	SearchPaths json.RawMessage `json:"searchPaths"`
	SplitDns    json.RawMessage `json:"splitDns"`
}

func runTailnetDNSShow(ctx context.Context, c *tailnetAPIClient, f *tailnetFlags, out io.Writer) error {
	get := func(suffix string) ([]byte, error) {
		return c.get(ctx, fmt.Sprintf("/tailnet/%s/dns/%s", url.PathEscape(f.tailnet), suffix))
	}
	nsBody, err := get("nameservers")
	if err != nil {
		return err
	}
	prefBody, err := get("preferences")
	if err != nil {
		return err
	}
	spBody, err := get("searchpaths")
	if err != nil {
		return err
	}
	splitBody, err := get("split-dns")
	if err != nil {
		return err
	}
	if f.jsonOut {
		combined := tailnetDNSShow{
			Nameservers: json.RawMessage(nsBody),
			Preferences: json.RawMessage(prefBody),
			SearchPaths: json.RawMessage(spBody),
			SplitDns:    json.RawMessage(splitBody),
		}
		buf, err := json.MarshalIndent(combined, "", "  ")
		if err != nil {
			return err
		}
		buf = append(buf, '\n')
		_, err = out.Write(buf)
		return err
	}
	var ns struct {
		DNS []string `json:"dns"`
	}
	if err := json.Unmarshal(nsBody, &ns); err != nil {
		return fmt.Errorf("parsing nameservers: %w", err)
	}
	var prefs struct {
		DNSPreferences struct {
			MagicDNSEnabled bool `json:"magicDNSEnabled"`
		} `json:"dnsPreferences"`
	}
	if err := json.Unmarshal(prefBody, &prefs); err != nil {
		return fmt.Errorf("parsing DNS preferences: %w", err)
	}
	var sp struct {
		SearchPaths []string `json:"searchPaths"`
	}
	if err := json.Unmarshal(spBody, &sp); err != nil {
		return fmt.Errorf("parsing search paths: %w", err)
	}
	var split struct {
		SplitDns map[string][]string `json:"splitDns"`
	}
	if err := json.Unmarshal(splitBody, &split); err != nil {
		return fmt.Errorf("parsing split DNS: %w", err)
	}
	fmt.Fprintf(out, "MagicDNS:     %s\n", yesNo(prefs.DNSPreferences.MagicDNSEnabled))
	fmt.Fprintf(out, "Nameservers:  %s\n", orNone(strings.Join(ns.DNS, ", ")))
	fmt.Fprintf(out, "Search paths: %s\n", orNone(strings.Join(sp.SearchPaths, ", ")))
	if len(split.SplitDns) == 0 {
		fmt.Fprintf(out, "Split DNS:    none\n")
		return nil
	}
	fmt.Fprintf(out, "Split DNS:\n")
	domains := make([]string, 0, len(split.SplitDns))
	for domain := range split.SplitDns {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	for _, domain := range domains {
		fmt.Fprintf(out, "  %s -> %s\n", domain, strings.Join(split.SplitDns[domain], ", "))
	}
	return nil
}

func tailnetPolicyShowCmd() *ffcli.Command {
	var f tailnetFlags
	fs := flag.NewFlagSet("tailnet policy show", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "show",
		ShortUsage: "tailscale tailnet policy show [--tailnet=<domain>|-, --api-key=<key>, --json]",
		ShortHelp:  "Show the tailnet ACL policy (HuJSON)",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			body, err := c.get(ctx, fmt.Sprintf("/tailnet/%s/acl?details=true", url.PathEscape(f.tailnet)))
			if err != nil {
				return err
			}
			return renderTailnetPolicy(body, f.jsonOut, os.Stdout)
		},
	}
}

func renderTailnetPolicy(body []byte, asJSON bool, out io.Writer) error {
	if asJSON {
		return writeRawJSON(body, out)
	}
	var resp struct {
		ACL      string   `json:"acl"`
		Warnings []string `json:"warnings"`
		Errors   []string `json:"errors"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("parsing ACL response: %w", err)
	}
	policy, err := decodePolicyACL(resp.ACL)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, policy); err != nil {
		return err
	}
	for _, w := range resp.Warnings {
		fmt.Fprintf(out, "warning: %s\n", w)
	}
	for _, e := range resp.Errors {
		fmt.Fprintf(out, "error: %s\n", e)
	}
	return nil
}

// decodePolicyACL decodes the policy file the coordination API returns in
// its "acl" field. That field holds base64-encoded HuJSON; a policy file
// that is not base64 is passed through unchanged.
func decodePolicyACL(acl string) (string, error) {
	if acl == "" {
		return "", nil
	}
	decoded, err := base64.StdEncoding.DecodeString(acl)
	if err != nil || !utf8.Valid(decoded) {
		return acl, nil
	}
	// Only treat the field as base64 when the decoded text looks like a
	// policy file; anything else is a policy file already in the clear.
	text := string(decoded)
	if !strings.Contains(text, "{") || !strings.Contains(text, "\"") {
		return acl, nil
	}
	return text, nil
}

func writeRawJSON(body []byte, out io.Writer) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, body, "", "  "); err != nil {
		_, werr := out.Write(body)
		return werr
	}
	buf.WriteByte('\n')
	_, err := out.Write(buf.Bytes())
	return err
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}
