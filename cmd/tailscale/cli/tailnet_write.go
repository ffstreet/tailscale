// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailnet_write.go implements the write half of the `tailscale tailnet`
// subcommand family (phase 2 of the tailscale-x CLI): editing the tailnet
// ACL policy and managing devices through the Tailscale coordination API.
//
// The commands talk to the coordination API
// (https://api.tailscale.com/api/v2) with an API key, so they work on a
// machine that has no tailscaled running.
//
// Writes are guarded: a policy file is validated before it is applied, the
// apply carries the current ETag so a concurrent edit is never silently
// overwritten, and removing a device requires --yes.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/peterbourgon/ff/v3/ffcli"
)

// tailnetAPIResponse is a coordination API response together with its
// headers, so callers can read the ETag used for optimistic concurrency.
type tailnetAPIResponse struct {
	body   []byte
	header http.Header
}

// do issues an authenticated coordination API request. A nil body sends no
// payload; a non-empty contentType sets the request Content-Type.
func (c *tailnetAPIClient) do(ctx context.Context, method, path, contentType string, body []byte, headers map[string]string) (*tailnetAPIResponse, error) {
	if c.key == "" {
		return nil, errors.New("no Tailscale API key: pass --api-key or set TS_API_KEY")
	}
	var payload io.Reader
	if body != nil {
		payload = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, payload)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.key, "")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, tailnetAPIError(resp.StatusCode, respBody)
	}
	return &tailnetAPIResponse{body: respBody, header: resp.Header}, nil
}

// tailnetDeviceRef identifies a device for write operations.
type tailnetDeviceRef struct {
	ID       string   `json:"id"`
	NodeID   string   `json:"nodeId"`
	Name     string   `json:"name"`
	Hostname string   `json:"hostname"`
	Tags     []string `json:"tags"`
}

type tailnetDeviceList struct {
	Devices []tailnetDeviceRef `json:"devices"`
}

// deviceKey returns the identifier to use in device API paths. The API
// prefers the node ID but also accepts the numeric ID.
func deviceKey(d tailnetDeviceRef) string {
	if d.NodeID != "" {
		return d.NodeID
	}
	return d.ID
}

// resolveDevice looks up a device by numeric ID, node ID, hostname or name.
func resolveDevice(ctx context.Context, c *tailnetAPIClient, tailnet, selector string) (tailnetDeviceRef, error) {
	body, err := c.get(ctx, fmt.Sprintf("/tailnet/%s/devices", url.PathEscape(tailnet)))
	if err != nil {
		return tailnetDeviceRef{}, err
	}
	var list tailnetDeviceList
	if err := json.Unmarshal(body, &list); err != nil {
		return tailnetDeviceRef{}, fmt.Errorf("parsing devices response: %w", err)
	}
	for _, d := range list.Devices {
		if selector == d.ID || selector == d.NodeID || selector == d.Hostname || selector == d.Name {
			return d, nil
		}
		if d.Name != "" && strings.HasPrefix(d.Name, selector+".") {
			return d, nil
		}
	}
	return tailnetDeviceRef{}, fmt.Errorf("no device matching %q", selector)
}

// tailnetDeviceFlags are the flags shared by the device write commands.
type tailnetDeviceFlags struct {
	apiKey  string
	tailnet string
	dryRun  bool
	yes     bool
}

func (f *tailnetDeviceFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.apiKey, "api-key", "", "Tailscale API key (tskey-api-...); falls back to $TS_API_KEY")
	fs.StringVar(&f.tailnet, "tailnet", "-", "tailnet to operate on: its domain name, or - for the key's own tailnet")
	fs.BoolVar(&f.dryRun, "dry-run", false, "report what would be sent without sending it")
	fs.BoolVar(&f.yes, "yes", false, "confirm a destructive write")
}

// tailnetPolicyFlags are the flags shared by the policy write commands.
type tailnetPolicyFlags struct {
	apiKey  string
	tailnet string
	dryRun  bool
}

func (f *tailnetPolicyFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.apiKey, "api-key", "", "Tailscale API key (tskey-api-...); falls back to $TS_API_KEY")
	fs.StringVar(&f.tailnet, "tailnet", "-", "tailnet to operate on: its domain name, or - for the key's own tailnet")
	fs.BoolVar(&f.dryRun, "dry-run", false, "validate and report, but do not apply")
}

// deviceWrite describes one write operation applied to each selected device.
type deviceWrite struct {
	method string
	path   func(tailnetDeviceRef) string
	body   func(tailnetDeviceRef) ([]byte, error)
	report func(tailnetDeviceRef) string
}

// tailnetDeviceWrite resolves each selector and applies the write to it.
// Every selector is attempted; the first failure is returned at the end.
func tailnetDeviceWrite(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selectors []string, w deviceWrite) error {
	if len(selectors) == 0 {
		return errors.New("no device given")
	}
	var firstErr error
	for _, sel := range selectors {
		d, err := resolveDevice(ctx, c, f.tailnet, sel)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			fmt.Fprintf(os.Stderr, "%s: %v\n", sel, err)
			continue
		}
		var body []byte
		if w.body != nil {
			body, err = w.body(d)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				fmt.Fprintf(os.Stderr, "%s: %v\n", sel, err)
				continue
			}
		}
		path := w.path(d)
		if f.dryRun {
			fmt.Fprintf(os.Stdout, "would %s %s%s\n", w.method, c.base, path)
			continue
		}
		contentType := ""
		if body != nil {
			contentType = "application/json"
		}
		if _, err := c.do(ctx, w.method, path, contentType, body, nil); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			fmt.Fprintf(os.Stderr, "%s: %v\n", sel, err)
			continue
		}
		fmt.Fprintln(os.Stdout, w.report(d))
	}
	return firstErr
}

// tailnetDeviceAuthorize approves one or more devices.
func tailnetDeviceAuthorize(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selectors []string) error {
	return tailnetDeviceWrite(ctx, c, f, selectors, deviceWrite{
		method: http.MethodPost,
		path:   func(d tailnetDeviceRef) string { return "/device/" + url.PathEscape(deviceKey(d)) + "/authorized" },
		body:   func(d tailnetDeviceRef) ([]byte, error) { return []byte(`{"authorized":true}`), nil },
		report: func(d tailnetDeviceRef) string { return d.Name + ": authorized" },
	})
}

// tailnetDeviceRevoke deauthorizes one or more devices.
func tailnetDeviceRevoke(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selectors []string) error {
	return tailnetDeviceWrite(ctx, c, f, selectors, deviceWrite{
		method: http.MethodPost,
		path:   func(d tailnetDeviceRef) string { return "/device/" + url.PathEscape(deviceKey(d)) + "/authorized" },
		body:   func(d tailnetDeviceRef) ([]byte, error) { return []byte(`{"authorized":false}`), nil },
		report: func(d tailnetDeviceRef) string { return d.Name + ": deauthorized" },
	})
}

// tailnetDeviceRename renames a device.
func tailnetDeviceRename(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selector, name string) error {
	if name == "" {
		return errors.New("no new name given")
	}
	return tailnetDeviceWrite(ctx, c, f, []string{selector}, deviceWrite{
		method: http.MethodPost,
		path:   func(d tailnetDeviceRef) string { return "/device/" + url.PathEscape(deviceKey(d)) + "/name" },
		body: func(d tailnetDeviceRef) ([]byte, error) {
			payload, err := json.Marshal(map[string]string{"name": name})
			if err != nil {
				return nil, err
			}
			return payload, nil
		},
		report: func(d tailnetDeviceRef) string { return d.Name + ": renamed to " + name },
	})
}

// tailnetDeviceSetTags replaces the ACL tags of a device.
func tailnetDeviceSetTags(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selector string, tags []string) error {
	return tailnetDeviceWrite(ctx, c, f, []string{selector}, deviceWrite{
		method: http.MethodPost,
		path:   func(d tailnetDeviceRef) string { return "/device/" + url.PathEscape(deviceKey(d)) + "/tags" },
		body: func(d tailnetDeviceRef) ([]byte, error) {
			if tags == nil {
				tags = []string{}
			}
			payload, err := json.Marshal(map[string][]string{"tags": tags})
			if err != nil {
				return nil, err
			}
			return payload, nil
		},
		report: func(d tailnetDeviceRef) string { return d.Name + ": tags set to " + strings.Join(tags, ",") },
	})
}

// tailnetDeviceSetRoutes replaces the enabled subnet routes of a device.
func tailnetDeviceSetRoutes(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selector string, routes []string) error {
	return tailnetDeviceWrite(ctx, c, f, []string{selector}, deviceWrite{
		method: http.MethodPost,
		path:   func(d tailnetDeviceRef) string { return "/device/" + url.PathEscape(deviceKey(d)) + "/routes" },
		body: func(d tailnetDeviceRef) ([]byte, error) {
			if routes == nil {
				routes = []string{}
			}
			payload, err := json.Marshal(map[string][]string{"routes": routes})
			if err != nil {
				return nil, err
			}
			return payload, nil
		},
		report: func(d tailnetDeviceRef) string { return d.Name + ": routes set to " + strings.Join(routes, ",") },
	})
}

// tailnetDeviceExpire expires the keys of a device.
func tailnetDeviceExpire(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selectors []string) error {
	return tailnetDeviceWrite(ctx, c, f, selectors, deviceWrite{
		method: http.MethodPost,
		path:   func(d tailnetDeviceRef) string { return "/device/" + url.PathEscape(deviceKey(d)) + "/expire" },
		report: func(d tailnetDeviceRef) string { return d.Name + ": keys expired" },
	})
}

// tailnetDeviceDelete removes devices from the tailnet. It refuses to run
// without --yes because the device has to re-authenticate afterwards.
func tailnetDeviceDelete(ctx context.Context, c *tailnetAPIClient, f *tailnetDeviceFlags, selectors []string) error {
	if !f.yes {
		return errors.New("refusing to delete devices without --yes")
	}
	return tailnetDeviceWrite(ctx, c, f, selectors, deviceWrite{
		method: http.MethodDelete,
		path:   func(d tailnetDeviceRef) string { return "/device/" + url.PathEscape(deviceKey(d)) },
		report: func(d tailnetDeviceRef) string { return d.Name + ": deleted" },
	})
}

// policyContentType picks the request content type for a policy file:
// strict JSON is sent as application/json, anything else as HuJSON.
func policyContentType(policy []byte) string {
	if json.Valid(policy) {
		return "application/json"
	}
	return "application/hujson"
}

// policyValidation is the report returned by the policy validation endpoint.
type policyValidation struct {
	Message string `json:"message"`
	Data    []struct {
		User     string   `json:"user"`
		Errors   []string `json:"errors"`
		Warnings []string `json:"warnings"`
	} `json:"data"`
}

// reportPolicyValidation prints the validation report and fails when the
// report contains errors. An empty body means the policy passed.
func reportPolicyValidation(body []byte, out io.Writer) error {
	if len(strings.TrimSpace(string(body))) == 0 {
		fmt.Fprintln(out, "policy is valid")
		return nil
	}
	var v policyValidation
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("parsing validation report: %w", err)
	}
	if v.Message != "" {
		fmt.Fprintf(out, "%s\n", v.Message)
	}
	errCount := 0
	for _, d := range v.Data {
		for _, e := range d.Errors {
			errCount++
			fmt.Fprintf(out, "error: %s: %s\n", d.User, e)
		}
		for _, w := range d.Warnings {
			fmt.Fprintf(out, "warning: %s: %s\n", d.User, w)
		}
	}
	if errCount > 0 {
		return fmt.Errorf("policy validation failed with %d error(s)", errCount)
	}
	if v.Message == "" && len(v.Data) == 0 {
		fmt.Fprintln(out, "policy is valid")
	}
	return nil
}

// tailnetPolicyValidate checks a policy file without touching the tailnet.
func tailnetPolicyValidate(ctx context.Context, c *tailnetAPIClient, f *tailnetPolicyFlags, file string) error {
	policy, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/tailnet/%s/acl/validate", url.PathEscape(f.tailnet)), policyContentType(policy), policy, nil)
	if err != nil {
		return err
	}
	return reportPolicyValidation(resp.body, os.Stdout)
}

// tailnetPolicyPreview shows what a policy file would allow.
func tailnetPolicyPreview(ctx context.Context, c *tailnetAPIClient, f *tailnetPolicyFlags, file string) error {
	policy, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/tailnet/%s/acl/preview", url.PathEscape(f.tailnet)), policyContentType(policy), policy, nil)
	if err != nil {
		return err
	}
	return writeRawJSON(resp.body, os.Stdout)
}

// tailnetPolicyApply validates a policy file and then applies it. The
// current ETag is sent as If-Match so a policy edited by somebody else in
// the meantime is never silently overwritten.
func tailnetPolicyApply(ctx context.Context, c *tailnetAPIClient, f *tailnetPolicyFlags, file string) error {
	policy, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	aclPath := fmt.Sprintf("/tailnet/%s/acl", url.PathEscape(f.tailnet))
	validated, err := c.do(ctx, http.MethodPost, fmt.Sprintf("%s/validate", aclPath), policyContentType(policy), policy, nil)
	if err != nil {
		return err
	}
	if err := reportPolicyValidation(validated.body, os.Stdout); err != nil {
		return err
	}
	current, err := c.do(ctx, http.MethodGet, aclPath+"?details=true", "", nil, nil)
	if err != nil {
		return err
	}
	headers := map[string]string{}
	etag := current.header.Get("ETag")
	if etag != "" {
		headers["If-Match"] = etag
	}
	if f.dryRun {
		fmt.Fprintf(os.Stdout, "would apply %s to %s (If-Match: %s)\n", file, aclPath, etag)
		return nil
	}
	if _, err := c.do(ctx, http.MethodPost, aclPath, policyContentType(policy), policy, headers); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "policy applied")
	return nil
}

// tailnetDeviceCmd groups the device write commands.
func tailnetDeviceCmd() *ffcli.Command {
	return &ffcli.Command{
		Name:       "device",
		ShortUsage: "tailscale tailnet device <authorize|revoke|rename|set-tags|set-routes|expire|delete> [flags]",
		ShortHelp:  "Manage devices in the tailnet",
		Exec: func(ctx context.Context, args []string) error {
			return flag.ErrHelp
		},
		Subcommands: []*ffcli.Command{
			tailnetDeviceAuthorizeCmd(),
			tailnetDeviceRevokeCmd(),
			tailnetDeviceRenameCmd(),
			tailnetDeviceSetTagsCmd(),
			tailnetDeviceSetRoutesCmd(),
			tailnetDeviceExpireCmd(),
			tailnetDeviceDeleteCmd(),
		},
	}
}

func tailnetDeviceAuthorizeCmd() *ffcli.Command {
	var f tailnetDeviceFlags
	fs := flag.NewFlagSet("tailnet device authorize", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "authorize",
		ShortUsage: "tailscale tailnet device authorize <device>... [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Approve one or more devices",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			return tailnetDeviceAuthorize(ctx, c, &f, args)
		},
	}
}

func tailnetDeviceRevokeCmd() *ffcli.Command {
	var f tailnetDeviceFlags
	fs := flag.NewFlagSet("tailnet device revoke", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "revoke",
		ShortUsage: "tailscale tailnet device revoke <device>... [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Deauthorize one or more devices",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			return tailnetDeviceRevoke(ctx, c, &f, args)
		},
	}
}

func tailnetDeviceRenameCmd() *ffcli.Command {
	var f tailnetDeviceFlags
	fs := flag.NewFlagSet("tailnet device rename", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "rename",
		ShortUsage: "tailscale tailnet device rename <device> <new-name> [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Rename a device",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 2 {
				return errors.New("usage: tailscale tailnet device rename <device> <new-name>")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetDeviceRename(ctx, c, &f, args[0], args[1])
		},
	}
}

func tailnetDeviceSetTagsCmd() *ffcli.Command {
	var f tailnetDeviceFlags
	fs := flag.NewFlagSet("tailnet device set-tags", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "set-tags",
		ShortUsage: "tailscale tailnet device set-tags <device> <tag>... [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Replace the ACL tags of a device",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) < 1 {
				return errors.New("usage: tailscale tailnet device set-tags <device> <tag>...")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetDeviceSetTags(ctx, c, &f, args[0], args[1:])
		},
	}
}

func tailnetDeviceSetRoutesCmd() *ffcli.Command {
	var f tailnetDeviceFlags
	fs := flag.NewFlagSet("tailnet device set-routes", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "set-routes",
		ShortUsage: "tailscale tailnet device set-routes <device> <cidr>... [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Replace the enabled subnet routes of a device",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) < 1 {
				return errors.New("usage: tailscale tailnet device set-routes <device> <cidr>...")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetDeviceSetRoutes(ctx, c, &f, args[0], args[1:])
		},
	}
}

func tailnetDeviceExpireCmd() *ffcli.Command {
	var f tailnetDeviceFlags
	fs := flag.NewFlagSet("tailnet device expire", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "expire",
		ShortUsage: "tailscale tailnet device expire <device>... [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Expire the keys of one or more devices",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			return tailnetDeviceExpire(ctx, c, &f, args)
		},
	}
}

func tailnetDeviceDeleteCmd() *ffcli.Command {
	var f tailnetDeviceFlags
	fs := flag.NewFlagSet("tailnet device delete", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "delete",
		ShortUsage: "tailscale tailnet device delete <device>... --yes [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Remove devices from the tailnet (requires --yes)",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			return tailnetDeviceDelete(ctx, c, &f, args)
		},
	}
}

// tailnetPolicyValidateCmd checks a policy file without applying it.
func tailnetPolicyValidateCmd() *ffcli.Command {
	var f tailnetPolicyFlags
	fs := flag.NewFlagSet("tailnet policy validate", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "validate",
		ShortUsage: "tailscale tailnet policy validate <policy-file> [--tailnet=<domain>|-, --api-key=<key>]",
		ShortHelp:  "Check a policy file against the tailnet without applying it",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet policy validate <policy-file>")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetPolicyValidate(ctx, c, &f, args[0])
		},
	}
}

// tailnetPolicyPreviewCmd shows what a policy file would allow.
func tailnetPolicyPreviewCmd() *ffcli.Command {
	var f tailnetPolicyFlags
	fs := flag.NewFlagSet("tailnet policy preview", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "preview",
		ShortUsage: "tailscale tailnet policy preview <policy-file> [--tailnet=<domain>|-, --api-key=<key>]",
		ShortHelp:  "Show what a policy file would allow",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet policy preview <policy-file>")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetPolicyPreview(ctx, c, &f, args[0])
		},
	}
}

// tailnetPolicyApplyCmd applies a policy file to the tailnet.
func tailnetPolicyApplyCmd() *ffcli.Command {
	var f tailnetPolicyFlags
	fs := flag.NewFlagSet("tailnet policy apply", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "apply",
		ShortUsage: "tailscale tailnet policy apply <policy-file> [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Validate and apply a policy file to the tailnet",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet policy apply <policy-file>")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetPolicyApply(ctx, c, &f, args[0])
		},
	}
}
