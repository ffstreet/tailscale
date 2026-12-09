// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailnetWriteDeviceAuthorize(t *testing.T) {
	var gotPath, gotMethod, gotBody, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/tailnet/-/devices":
			io.WriteString(w, `{"devices":[{"id":"123","nodeId":"node-1","name":"mbp.example.ts.net","hostname":"mbp"}]}`)
		case "/api/v2/device/node-1/authorized":
			gotPath, gotMethod, gotAuth = r.URL.Path, r.Method, r.Header.Get("Authorization")
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			io.WriteString(w, `{}`)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetDeviceFlags{tailnet: "-"}
	if err := tailnetDeviceAuthorize(context.Background(), c, f, []string{"mbp"}); err != nil {
		t.Fatalf("authorize failed: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/api/v2/device/node-1/authorized" {
		t.Errorf("path = %q, want /api/v2/device/node-1/authorized", gotPath)
	}
	if gotBody != `{"authorized":true}` {
		t.Errorf("body = %q, want {\"authorized\":true}", gotBody)
	}
	if !strings.HasPrefix(gotAuth, "Basic ") {
		t.Errorf("Authorization = %q, want Basic auth", gotAuth)
	}
}

func TestTailnetWriteDeviceRevokeSendsFalse(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/tailnet/-/devices" {
			io.WriteString(w, `{"devices":[{"id":"123","nodeId":"node-1","name":"mbp.example.ts.net","hostname":"mbp"}]}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetDeviceFlags{tailnet: "-"}
	if err := tailnetDeviceRevoke(context.Background(), c, f, []string{"mbp"}); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	if gotBody != `{"authorized":false}` {
		t.Errorf("body = %q, want {\"authorized\":false}", gotBody)
	}
}

func TestTailnetWriteDeviceDeleteNeedsYes(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetDeviceFlags{tailnet: "-"}
	err := tailnetDeviceDelete(context.Background(), c, f, []string{"node-1"})
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("err = %v, want refusal without --yes", err)
	}
	if called {
		t.Error("API was called even though --yes was missing")
	}
}

func TestTailnetWriteDeviceDryRunDoesNotWrite(t *testing.T) {
	var wrote bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"devices":[{"id":"123","nodeId":"node-1","name":"mbp.example.ts.net","hostname":"mbp"}]}`)
			return
		}
		wrote = true
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetDeviceFlags{tailnet: "-", dryRun: true}
	if err := tailnetDeviceAuthorize(context.Background(), c, f, []string{"mbp"}); err != nil {
		t.Fatalf("dry run failed: %v", err)
	}
	if wrote {
		t.Error("a write reached the API during a dry run")
	}
}

func TestTailnetWritePolicyApplySendsIfMatch(t *testing.T) {
	var gotMethod, gotPath, gotIfMatch, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/acl":
			w.Header().Set("ETag", `"etag-1"`)
			io.WriteString(w, `{"acl":"e30="}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/acl/validate":
			io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/acl":
			gotMethod, gotPath, gotIfMatch = r.Method, r.URL.Path, r.Header.Get("If-Match")
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			io.WriteString(w, `{}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	file := writeTempPolicy(t, `{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`)

	c := newTestTailnetClient(srv.URL)
	f := &tailnetPolicyFlags{tailnet: "-"}
	if err := tailnetPolicyApply(context.Background(), c, f, file); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v2/tailnet/-/acl" {
		t.Errorf("apply request = %s %s, want POST /api/v2/tailnet/-/acl", gotMethod, gotPath)
	}
	if gotIfMatch != `"etag-1"` {
		t.Errorf("If-Match = %q, want \"etag-1\"", gotIfMatch)
	}
	if !strings.Contains(gotBody, `"grants"`) {
		t.Errorf("body = %q, want the policy file contents", gotBody)
	}
}

func TestTailnetWritePolicyApplyRefusesInvalidPolicy(t *testing.T) {
	applied := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/validate") {
			io.WriteString(w, `{"message":"test(s) failed","data":[{"user":"a@example.com","errors":["boom"]}]}`)
			return
		}
		applied = true
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	file := writeTempPolicy(t, `{"grants":[]}`)

	c := newTestTailnetClient(srv.URL)
	f := &tailnetPolicyFlags{tailnet: "-"}
	err := tailnetPolicyApply(context.Background(), c, f, file)
	if err == nil || !strings.Contains(err.Error(), "validation failed") {
		t.Fatalf("err = %v, want a validation failure", err)
	}
	if applied {
		t.Error("policy was applied even though validation failed")
	}
}

func TestTailnetWritePolicyShowDecodesBase64(t *testing.T) {
	policy := `{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`
	enc := base64.StdEncoding.EncodeToString([]byte(policy))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("details") != "true" {
			t.Errorf("policy show did not ask for details=true: %s", r.URL.String())
		}
		io.WriteString(w, `{"acl":"`+enc+`"}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	body, err := c.get(context.Background(), "/tailnet/-/acl?details=true")
	if err != nil {
		t.Fatalf("get acl: %v", err)
	}
	var buf strings.Builder
	if err := renderTailnetPolicy(body, false, &buf); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"grants"`) {
		t.Errorf("policy output missing content:\n%s", buf.String())
	}
}

// writeTempPolicy writes a policy file into a temporary directory and
// returns its path.
func writeTempPolicy(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.hujson")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("writing temp policy: %v", err)
	}
	return path
}
