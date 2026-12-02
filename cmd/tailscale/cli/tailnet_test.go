
// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestTailnetClient(base string) *tailnetAPIClient {
	c := newTailnetAPIClient("tskey-api-test")
	c.base = base + "/api/v2"
	return c
}

func TestTailnetGetSendsBasicAuth(t *testing.T) {
	var gotPath, gotMethod, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		gotAuth = r.Header.Get("Authorization")
		io.WriteString(w, `{"devices":[]}`)
	}))
	defer srv.Close()
	c := newTestTailnetClient(srv.URL)
	if _, err := c.get(context.Background(), "/tailnet/-/devices"); err != nil {
		t.Fatalf("get() failed: %v", err)
	}
	if gotMethod != "GET" {
		t.Errorf("method = %q, want GET", gotMethod)
	}
	if gotPath != "/api/v2/tailnet/-/devices" {
		t.Errorf("path = %q, want /api/v2/tailnet/-/devices", gotPath)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("tskey-api-test:"))
	if gotAuth != wantAuth {
		t.Errorf("Authorization = %q, want %q", gotAuth, wantAuth)
	}
}

func TestTailnetGetRequiresAPIKey(t *testing.T) {
	c := newTailnetAPIClient("")
	_, err := c.get(context.Background(), "/tailnet/-/devices")
	if err == nil || !strings.Contains(err.Error(), "no Tailscale API key") {
		t.Fatalf("err = %v, want missing-key error", err)
	}
}

func TestTailnetGetAuthError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"message":"invalid API token"}`)
	}))
	defer srv.Close()
	_, err := newTestTailnetClient(srv.URL).get(context.Background(), "/tailnet/-/devices")
	if err == nil || !strings.Contains(err.Error(), "API key rejected") || !strings.Contains(err.Error(), "invalid API token") {
		t.Fatalf("err = %v, want 401 carrying API message", err)
	}
}

func TestTailnetGetServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `{"message":"boom"}`)
	}))
	defer srv.Close()
	_, err := newTestTailnetClient(srv.URL).get(context.Background(), "/tailnet/-/acl")
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want HTTP 500 carrying message", err)
	}
}

func TestTailnetDevicesRender(t *testing.T) {
	body := []byte(`{"devices":[{"id":"1","name":"mbp.example.ts.net","hostname":"mbp","os":"macOS","user":"user@example.com","tags":["tag:server"],"addresses":["100.64.0.1"],"authorized":true,"online":false},{"id":"2","name":"phone.example.ts.net","hostname":"phone","os":"iOS","user":"user@example.com","addresses":["100.64.0.2"],"authorized":false,"online":true}]}`)
	var buf bytes.Buffer
	if err := renderTailnetDevices(body, false, &buf); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	for _, want := range []string{"mbp.example.ts.net", "macOS", "user@example.com", "yes", "no", "tag:server", "100.64.0.1", "phone.example.ts.net", "iOS"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output missing %q in:\n%s", want, buf.String())
		}
	}
}

func TestTailnetDevicesRenderJSON(t *testing.T) {
	body := []byte(`{"devices":[]}`)
	var buf bytes.Buffer
	if err := renderTailnetDevices(body, true, &buf); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"devices"`) {
		t.Errorf("JSON output = %q, want raw body", buf.String())
	}
}

func TestTailnetDNSShowRender(t *testing.T) {
	var nameserversHit, preferencesHit, searchpathsHit, splitHit bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/tailnet/-/dns/nameservers", func(w http.ResponseWriter, r *http.Request) {
		nameserversHit = true
		io.WriteString(w, `{"dns":["1.1.1.1","8.8.8.8"]}`)
	})
	mux.HandleFunc("/api/v2/tailnet/-/dns/preferences", func(w http.ResponseWriter, r *http.Request) {
		preferencesHit = true
		io.WriteString(w, `{"dnsPreferences":{"magicDNSEnabled":true}}`)
	})
	mux.HandleFunc("/api/v2/tailnet/-/dns/searchpaths", func(w http.ResponseWriter, r *http.Request) {
		searchpathsHit = true
		io.WriteString(w, `{"searchPaths":["example.internal"]}`)
	})
	mux.HandleFunc("/api/v2/tailnet/-/dns/split-dns", func(w http.ResponseWriter, r *http.Request) {
		splitHit = true
		io.WriteString(w, `{"splitDns":{"internal.example":["100.100.100.100"]}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var buf bytes.Buffer
	f := &tailnetFlags{tailnet: "-"}
	if err := runTailnetDNSShow(context.Background(), newTestTailnetClient(srv.URL), f, &buf); err != nil {
		t.Fatalf("runTailnetDNSShow failed: %v", err)
	}
	if !nameserversHit || !preferencesHit || !searchpathsHit || !splitHit {
		t.Fatalf("not all DNS endpoints queried: ns=%v pref=%v sp=%v split=%v", nameserversHit, preferencesHit, searchpathsHit, splitHit)
	}
	for _, want := range []string{"MagicDNS:     yes", "1.1.1.1", "8.8.8.8", "example.internal", "internal.example", "100.100.100.100"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output missing %q in:\n%s", want, buf.String())
		}
	}
}

func TestTailnetPolicyShowRender(t *testing.T) {
	acl := `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/tailnet/-/acl" {
			t.Errorf("path = %q, want /api/v2/tailnet/-/acl", r.URL.Path)
		}
		body, _ := json.Marshal(map[string]string{"acl": acl})
		w.Write(body)
	}))
	defer srv.Close()
	c := newTestTailnetClient(srv.URL)
	policyBody, err := c.get(context.Background(), "/tailnet/-/acl")
	if err != nil {
		t.Fatalf("get acl: %v", err)
	}
	var buf bytes.Buffer
	if err := renderTailnetPolicy(policyBody, false, &buf); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"acls"`) || !strings.Contains(buf.String(), "accept") {
		t.Errorf("policy output missing content:\n%s", buf.String())
	}
}
