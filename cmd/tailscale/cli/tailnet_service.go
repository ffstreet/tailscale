// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailnet_service.go implements the `tailscale tailnet service` subcommand
// family (phase 2 of the tailscale-x CLI): defining, inspecting and removing
// tailnet VIP services, and approving the nodes that host them, through the
// Tailscale coordination API.
//
// The commands talk to the coordination API
// (https://api.tailscale.com/api/v2) with an API key, so they work on a
// machine that has no tailscaled running.
//
// Writes are guarded: `set` reads the current definition first so
// auto-allocated VIP addresses are carried forward instead of being lost,
// `delete` requires --yes, and every write accepts --dry-run.

package cli

import (
	"context"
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

	"github.com/peterbourgon/ff/v3/ffcli"
)

// tailnetServiceFlags are the flags shared by the service write commands.
// They match the device write flags: an API key, the tailnet, a --dry-run
// switch and a --yes guard for destructive operations.
type tailnetServiceFlags = tailnetDeviceFlags

// tailnetVIPService is the coordination API representation of a tailnet VIP
// service. It mirrors the API types used by Tailscale's own admin client.
type tailnetVIPService struct {
	ID          string            `json:"id,omitempty"`
	Name        string            `json:"name,omitempty"`
	Addrs       []string          `json:"addrs,omitempty"`
	Comment     string            `json:"comment,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Ports       []string          `json:"ports,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
}

type tailnetVIPServiceList struct {
	VIPServices []tailnetVIPService `json:"vipServices"`
}

// tailnetServiceHost is one node approved to host a VIP service.
type tailnetServiceHost struct {
	NodeID        string `json:"nodeId"`
	ApprovalLevel string `json:"approvalLevel"`
	Configured    string `json:"configured"`
}

type tailnetServiceHostList struct {
	Hosts []tailnetServiceHost `json:"hosts"`
}

// tailnetServiceName normalizes a service name: a bare label gets the
// required svc: prefix, and path or DNS syntax is rejected.
func tailnetServiceName(name string) (string, error) {
	if name == "" {
		return "", errors.New("no service name given")
	}
	if !strings.Contains(name, ":") {
		name = "svc:" + name
	}
	if !strings.HasPrefix(name, "svc:") {
		return "", fmt.Errorf("service name must start with svc:, got %q", name)
	}
	label := strings.TrimPrefix(name, "svc:")
	if label == "" || strings.ContainsAny(label, "/.") {
		return "", fmt.Errorf("invalid service name %q: want svc:<label> without dots or slashes", name)
	}
	return name, nil
}

// tailnetServicePath builds a path under the tailnet's vip-services
// collection, where suffix is "", "/<name>" or "/<name>/devices".
func tailnetServicePath(tailnet, suffix string) string {
	return fmt.Sprintf("/tailnet/%s/vip-services%s", url.PathEscape(tailnet), suffix)
}

func tailnetServiceCmd() *ffcli.Command {
	return &ffcli.Command{
		Name:       "service",
		ShortUsage: "tailscale tailnet service <list|show|set|delete|hosts|approve> [flags]",
		ShortHelp:  "Manage tailnet VIP services",
		Exec: func(ctx context.Context, args []string) error {
			return flag.ErrHelp
		},
		Subcommands: []*ffcli.Command{
			tailnetServiceListCmd(),
			tailnetServiceShowCmd(),
			tailnetServiceSetCmd(),
			tailnetServiceDeleteCmd(),
			tailnetServiceHostsCmd(),
			tailnetServiceApproveCmd(),
		},
	}
}

func tailnetServiceListCmd() *ffcli.Command {
	var f tailnetFlags
	fs := flag.NewFlagSet("tailnet service list", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "list",
		ShortUsage: "tailscale tailnet service list [--tailnet=<domain>|-, --api-key=<key>, --json]",
		ShortHelp:  "List VIP services defined in the tailnet",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			c := newTailnetAPIClient(f.apiKey)
			body, err := c.get(ctx, tailnetServicePath(f.tailnet, ""))
			if err != nil {
				return err
			}
			return renderTailnetServiceList(body, f.jsonOut, os.Stdout)
		},
	}
}

func renderTailnetServiceList(body []byte, asJSON bool, out io.Writer) error {
	if asJSON {
		return writeRawJSON(body, out)
	}
	var resp tailnetVIPServiceList
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("parsing services response: %w", err)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	defer tw.Flush()
	fmt.Fprintf(tw, "NAME\tVIP\tPORTS\tTAGS\n")
	for _, s := range resp.VIPServices {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			s.Name,
			orNone(vipV4(s.Addrs)),
			orNone(strings.Join(s.Ports, ",")),
			orNone(strings.Join(s.Tags, ",")))
	}
	return nil
}

// vipV4 returns the IPv4 address of a service, if any. The API lists the
// IPv4 address first, but the order is not contractual.
func vipV4(addrs []string) string {
	for _, a := range addrs {
		if !strings.Contains(a, ":") {
			return a
		}
	}
	return ""
}

func tailnetServiceShowCmd() *ffcli.Command {
	var f tailnetFlags
	fs := flag.NewFlagSet("tailnet service show", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "show",
		ShortUsage: "tailscale tailnet service show <name> [--tailnet=<domain>|-, --api-key=<key>, --json]",
		ShortHelp:  "Show one VIP service",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet service show <name>")
			}
			name, err := tailnetServiceName(args[0])
			if err != nil {
				return err
			}
			c := newTailnetAPIClient(f.apiKey)
			body, err := c.get(ctx, tailnetServicePath(f.tailnet, "/"+url.PathEscape(name)))
			if err != nil {
				return err
			}
			return renderTailnetServiceShow(body, f.jsonOut, os.Stdout)
		},
	}
}

func renderTailnetServiceShow(body []byte, asJSON bool, out io.Writer) error {
	if asJSON {
		return writeRawJSON(body, out)
	}
	var s tailnetVIPService
	if err := json.Unmarshal(body, &s); err != nil {
		return fmt.Errorf("parsing service response: %w", err)
	}
	fmt.Fprintf(out, "Name:  %s\n", s.Name)
	fmt.Fprintf(out, "VIPs:  %s\n", orNone(strings.Join(s.Addrs, ", ")))
	fmt.Fprintf(out, "Ports: %s\n", orNone(strings.Join(s.Ports, ", ")))
	fmt.Fprintf(out, "Tags:  %s\n", orNone(strings.Join(s.Tags, ", ")))
	if s.Comment != "" {
		fmt.Fprintf(out, "Comment: %s\n", s.Comment)
	}
	if len(s.Annotations) > 0 {
		keys := make([]string, 0, len(s.Annotations))
		for k := range s.Annotations {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(out, "Annotation %s: %s\n", k, s.Annotations[k])
		}
	}
	return nil
}

// splitCommaList splits a comma-separated flag value into a clean list.
// An empty value yields nil.
func splitCommaList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func tailnetServiceSetCmd() *ffcli.Command {
	var f tailnetServiceFlags
	fs := flag.NewFlagSet("tailnet service set", flag.ExitOnError)
	f.register(fs)
	var ports, tags, addrs, comment string
	fs.StringVar(&ports, "ports", "", "ports the service serves, comma-separated (e.g. tcp:8080,tcp:8799)")
	fs.StringVar(&tags, "tags", "", "ACL tags of the service, comma-separated (e.g. tag:host)")
	fs.StringVar(&addrs, "addrs", "", "VIP addresses to request; omitted keeps existing ones or auto-allocates")
	fs.StringVar(&comment, "comment", "", "free-text comment shown in the admin panel")
	return &ffcli.Command{
		Name:       "set",
		ShortUsage: "tailscale tailnet service set <name> --ports=tcp:8080,... [--tags=tag:x,...] [--addrs=100.x,...] [--comment=text] [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Create or update a VIP service definition",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet service set <name> --ports=tcp:8080,...")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetServiceSet(ctx, c, &f, args[0], splitCommaList(ports), splitCommaList(tags), splitCommaList(addrs), comment, os.Stdout)
		},
	}
}

// tailnetServiceSet creates or updates a VIP service. The current definition
// is read first so VIP addresses that were auto-allocated at creation time
// are carried forward: the coordination API refuses an update that would
// silently drop them. A failed read (typically the service not existing
// yet) is not fatal; the update then proceeds without carried-forward
// addresses.
func tailnetServiceSet(ctx context.Context, c *tailnetAPIClient, f *tailnetServiceFlags, name string, ports, tags, addrs []string, comment string, out io.Writer) error {
	svcName, err := tailnetServiceName(name)
	if err != nil {
		return err
	}
	if len(ports) == 0 {
		return errors.New("no ports given: pass --ports=tcp:8080,...")
	}
	path := tailnetServicePath(f.tailnet, "/"+url.PathEscape(svcName))
	payload := tailnetVIPService{
		Name:    svcName,
		Ports:   ports,
		Tags:    tags,
		Addrs:   addrs,
		Comment: comment,
	}
	if len(addrs) == 0 {
		if curBody, err := c.get(ctx, path); err == nil {
			var cur tailnetVIPService
			if json.Unmarshal(curBody, &cur) == nil {
				payload.Addrs = cur.Addrs
				if comment == "" {
					payload.Comment = cur.Comment
				}
			}
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if f.dryRun {
		fmt.Fprintf(out, "would PUT %s%s with %s\n", c.base, path, body)
		return nil
	}
	resp, err := c.do(ctx, http.MethodPut, path, "application/json", body, nil)
	if err != nil {
		return err
	}
	var updated tailnetVIPService
	if json.Unmarshal(resp.body, &updated) == nil && len(updated.Addrs) > 0 {
		fmt.Fprintf(out, "service %s set (VIPs: %s)\n", svcName, strings.Join(updated.Addrs, ", "))
		return nil
	}
	fmt.Fprintf(out, "service %s set\n", svcName)
	return nil
}

func tailnetServiceDeleteCmd() *ffcli.Command {
	var f tailnetServiceFlags
	fs := flag.NewFlagSet("tailnet service delete", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "delete",
		ShortUsage: "tailscale tailnet service delete <name> --yes [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Remove a VIP service definition (requires --yes)",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet service delete <name> --yes")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetServiceDelete(ctx, c, &f, args[0], os.Stdout)
		},
	}
}

// tailnetServiceDelete removes a VIP service definition. It refuses to run
// without --yes because hosts stop serving the service's VIP afterwards.
func tailnetServiceDelete(ctx context.Context, c *tailnetAPIClient, f *tailnetServiceFlags, name string, out io.Writer) error {
	if !f.yes {
		return errors.New("refusing to delete a service without --yes")
	}
	svcName, err := tailnetServiceName(name)
	if err != nil {
		return err
	}
	path := tailnetServicePath(f.tailnet, "/"+url.PathEscape(svcName))
	if f.dryRun {
		fmt.Fprintf(out, "would DELETE %s%s\n", c.base, path)
		return nil
	}
	if _, err := c.do(ctx, http.MethodDelete, path, "", nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(out, "service %s deleted\n", svcName)
	return nil
}

func tailnetServiceHostsCmd() *ffcli.Command {
	var f tailnetFlags
	fs := flag.NewFlagSet("tailnet service hosts", flag.ExitOnError)
	f.register(fs)
	return &ffcli.Command{
		Name:       "hosts",
		ShortUsage: "tailscale tailnet service hosts <name> [--tailnet=<domain>|-, --api-key=<key>, --json]",
		ShortHelp:  "List the devices approved to host a VIP service",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet service hosts <name>")
			}
			name, err := tailnetServiceName(args[0])
			if err != nil {
				return err
			}
			c := newTailnetAPIClient(f.apiKey)
			body, err := c.get(ctx, tailnetServicePath(f.tailnet, "/"+url.PathEscape(name)+"/devices"))
			if err != nil {
				return err
			}
			return renderTailnetServiceHosts(body, f.jsonOut, os.Stdout)
		},
	}
}

func renderTailnetServiceHosts(body []byte, asJSON bool, out io.Writer) error {
	if asJSON {
		return writeRawJSON(body, out)
	}
	var resp tailnetServiceHostList
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("parsing service hosts response: %w", err)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	defer tw.Flush()
	fmt.Fprintf(tw, "NODEID\tAPPROVAL\tCONFIGURED\n")
	for _, h := range resp.Hosts {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", h.NodeID, orNone(h.ApprovalLevel), orNone(h.Configured))
	}
	return nil
}

func tailnetServiceApproveCmd() *ffcli.Command {
	var f tailnetServiceFlags
	fs := flag.NewFlagSet("tailnet service approve", flag.ExitOnError)
	f.register(fs)
	var device string
	var revoke bool
	fs.StringVar(&device, "device", "", "device to approve as a host (ID, node ID, hostname or name)")
	fs.BoolVar(&revoke, "revoke", false, "withdraw the host approval instead of granting it")
	return &ffcli.Command{
		Name:       "approve",
		ShortUsage: "tailscale tailnet service approve <name> --device=<device> [--revoke] [--tailnet=<domain>|-, --api-key=<key>, --dry-run]",
		ShortHelp:  "Approve a device as a host of a VIP service",
		FlagSet:    fs,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("usage: tailscale tailnet service approve <name> --device=<device>")
			}
			if device == "" {
				return errors.New("no device given: pass --device=<device>")
			}
			c := newTailnetAPIClient(f.apiKey)
			return tailnetServiceApprove(ctx, c, &f, args[0], device, !revoke, os.Stdout)
		},
	}
}

// tailnetServiceApprove approves or unapproves one device as a host of a
// VIP service. The device is resolved from the tailnet device list, so any
// selector the device commands accept works here too. The approval request
// body mirrors the device-authorization endpoint and is to be verified
// against a real tailnet on first use.
func tailnetServiceApprove(ctx context.Context, c *tailnetAPIClient, f *tailnetServiceFlags, name, deviceSel string, approve bool, out io.Writer) error {
	svcName, err := tailnetServiceName(name)
	if err != nil {
		return err
	}
	d, err := resolveDevice(ctx, c, f.tailnet, deviceSel)
	if err != nil {
		return err
	}
	path := tailnetServicePath(f.tailnet, "/"+url.PathEscape(svcName)+"/device/"+url.PathEscape(deviceKey(d))+"/approved")
	body := []byte(`{"approved":true}`)
	if !approve {
		body = []byte(`{"approved":false}`)
	}
	if f.dryRun {
		fmt.Fprintf(out, "would POST %s%s with %s\n", c.base, path, body)
		return nil
	}
	if _, err := c.do(ctx, http.MethodPost, path, "application/json", body, nil); err != nil {
		return err
	}
	if approve {
		fmt.Fprintf(out, "%s: approved as host of %s\n", d.Name, svcName)
	} else {
		fmt.Fprintf(out, "%s: unapproved as host of %s\n", d.Name, svcName)
	}
	return nil
}
