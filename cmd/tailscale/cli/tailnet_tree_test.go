// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"testing"

	"github.com/peterbourgon/ff/v3/ffcli"
)

// TestTailnetCommandTree checks that the write commands are registered
// under the tailnet command family, so a missing registration cannot pass
// the build.
func TestTailnetCommandTree(t *testing.T) {
	names := func(cmds []*ffcli.Command) []string {
		out := make([]string, 0, len(cmds))
		for _, c := range cmds {
			out = append(out, c.Name)
		}
		return out
	}
	has := func(list []string, want string) bool {
		for _, s := range list {
			if s == want {
				return true
			}
		}
		return false
	}
	root := tailnetCmd()
	got := names(root.Subcommands)
	for _, w := range []string{"devices", "dns", "policy", "device", "service"} {
		if !has(got, w) {
			t.Errorf("tailnet command is missing the %q subcommand (have %v)", w, got)
		}
	}
	var policy, device, service *ffcli.Command
	for _, c := range root.Subcommands {
		switch c.Name {
		case "policy":
			policy = c
		case "device":
			device = c
		case "service":
			service = c
		}
	}
	if policy == nil {
		t.Fatal("no policy subcommand")
	}
	for _, w := range []string{"show", "validate", "preview", "apply"} {
		if !has(names(policy.Subcommands), w) {
			t.Errorf("tailnet policy is missing the %q subcommand (have %v)", w, names(policy.Subcommands))
		}
	}
	if device == nil {
		t.Fatal("no device subcommand")
	}
	for _, w := range []string{"list", "show", "set", "delete", "hosts", "approve"} {
		if !has(names(service.Subcommands), w) {
			t.Errorf("tailnet service is missing the %q subcommand (have %v)", w, names(service.Subcommands))
		}
	}
	for _, w := range []string{"authorize", "revoke", "rename", "set-tags", "set-routes", "expire", "delete"} {
		if !has(names(device.Subcommands), w) {
			t.Errorf("tailnet device is missing the %q subcommand (have %v)", w, names(device.Subcommands))
		}
	}
}
