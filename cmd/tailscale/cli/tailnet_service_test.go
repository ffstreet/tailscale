// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTailnetServiceListRendersTable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/tailnet/-/vip-services" {
			t.Errorf("path = %q, want /api/v2/tailnet/-/vip-services", r.URL.Path)
		}
		io.WriteString(w, `{"vipServices":[{"id":"v1","name":"svc:llm","addrs":["100.78.6.43","fd7a:115c:a1e0::1"],"ports":["tcp:8080"],"tags":["tag:msi-z790p"]}]}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	body, err := c.get(context.Background(), "/tailnet/-/vip-services")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var buf strings.Builder
	if err := renderTailnetServiceList(body, false, &buf); err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{"svc:llm", "100.78.6.43", "tcp:8080", "tag:msi-z790p"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("table output missing %q:\n%s", want, buf.String())
		}
	}
}

func TestTailnetServiceNameNormalizesLabel(t *testing.T) {
	got, err := tailnetServiceName("web")
	if err != nil || got != "svc:web" {
		t.Errorf("tailnetServiceName(\"web\") = %q, %v; want svc:web, nil", got, err)
	}
	if _, err := tailnetServiceName(""); err == nil {
		t.Error("empty service name should fail")
	}
	if _, err := tailnetServiceName("svc:a.b"); err == nil {
		t.Error("dotted service name should fail")
	}
}

func TestTailnetServiceSetCarriesForwardAddrs(t *testing.T) {
	var gotMethod, gotPath, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/vip-services/svc:web":
			io.WriteString(w, `{"name":"svc:web","addrs":["100.120.74.164"],"ports":["tcp:8810"],"tags":["tag:dh-mt-mbp"]}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v2/tailnet/-/vip-services/svc:web":
			gotMethod, gotPath = r.Method, r.URL.Path
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			io.WriteString(w, `{"name":"svc:web","addrs":["100.120.74.164"],"ports":["tcp:8810","tcp:8799"]}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetServiceFlags{tailnet: "-"}
	var buf strings.Builder
	if err := tailnetServiceSet(context.Background(), c, f, "web", splitCommaList("tcp:8810,tcp:8799"), splitCommaList("tag:dh-mt-mbp"), nil, "", &buf); err != nil {
		t.Fatalf("set: %v", err)
	}
	if gotMethod != http.MethodPut || gotPath != "/api/v2/tailnet/-/vip-services/svc:web" {
		t.Errorf("request = %s %s, want PUT /api/v2/tailnet/-/vip-services/svc:web", gotMethod, gotPath)
	}
	if !strings.Contains(gotBody, `"addrs":["100.120.74.164"]`) {
		t.Errorf("update dropped existing addrs: %s", gotBody)
	}
	if !strings.Contains(gotBody, `"ports":["tcp:8810","tcp:8799"]`) {
		t.Errorf("body missing new ports: %s", gotBody)
	}
}

func TestTailnetServiceSetDryRunDoesNotWrite(t *testing.T) {
	var wrote bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			wrote = true
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetServiceFlags{tailnet: "-", dryRun: true}
	var buf strings.Builder
	if err := tailnetServiceSet(context.Background(), c, f, "fresh", splitCommaList("tcp:8080"), nil, nil, "", &buf); err != nil {
		t.Fatalf("dry run set: %v", err)
	}
	if wrote {
		t.Error("a write reached the API during a dry run")
	}
	if !strings.Contains(buf.String(), "would PUT") {
		t.Errorf("dry run output missing plan: %s", buf.String())
	}
}

func TestTailnetServiceDeleteNeedsYes(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetServiceFlags{tailnet: "-"}
	var buf strings.Builder
	err := tailnetServiceDelete(context.Background(), c, f, "svc:web", &buf)
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("err = %v, want refusal without --yes", err)
	}
	if called {
		t.Error("API was called even though --yes was missing")
	}
}

func TestTailnetServiceApproveSendsApprovedTrue(t *testing.T) {
	var gotMethod, gotPath, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/devices":
			io.WriteString(w, `{"devices":[{"id":"123","nodeId":"nHost11CNTRL","name":"host.example.ts.net","hostname":"host"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/vip-services/svc:web/device/nHost11CNTRL/approved":
			gotMethod, gotPath = r.Method, r.URL.Path
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			io.WriteString(w, `{}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	f := &tailnetServiceFlags{tailnet: "-"}
	var buf strings.Builder
	if err := tailnetServiceApprove(context.Background(), c, f, "web", "host", true, &buf); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/api/v2/tailnet/-/vip-services/svc:web/device/nHost11CNTRL/approved" {
		t.Errorf("path = %q", gotPath)
	}
	if gotBody != `{"approved":true}` {
		t.Errorf("body = %q, want the approved:true payload", gotBody)
	}
}

func TestTailnetServiceHostsRendersTable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/tailnet/-/vip-services/svc:mtbots/devices" {
			t.Errorf("path = %q", r.URL.Path)
		}
		io.WriteString(w, `{"hosts":[{"nodeId":"nHost11CNTRL","approvalLevel":"approved:manual","configured":"ready"}]}`)
	}))
	defer srv.Close()

	c := newTestTailnetClient(srv.URL)
	body, err := c.get(context.Background(), "/tailnet/-/vip-services/svc:mtbots/devices")
	if err != nil {
		t.Fatalf("hosts: %v", err)
	}
	var buf strings.Builder
	if err := renderTailnetServiceHosts(body, false, &buf); err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(buf.String(), "approved:manual") || !strings.Contains(buf.String(), "nHost11CNTRL") {
		t.Errorf("hosts output missing fields:\n%s", buf.String())
	}
}
