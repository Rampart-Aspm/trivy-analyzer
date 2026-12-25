//go:build live

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

// TestSmoke asks a running analyzer (LIVE_ADDR) what Rampart asks: is it well, what is it, and one library and one system package whose
// vulnerabilities are known. scripts/kind.sh runs it against the chart in a cluster.
func TestSmoke(t *testing.T) {
	addr := os.Getenv("LIVE_ADDR")
	if addr == "" {
		t.Fatal("LIVE_ADDR is required")
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c := analyzerv1.NewAnalyzerServiceClient(conn)
	h, err := c.HealthCheck(t.Context(), &analyzerv1.HealthCheckRequest{})
	if err != nil || h.GetStatus() != analyzerv1.HealthCheckResponse_SERVING || !strings.Contains(h.GetMessage(), "database of") {
		t.Fatalf("health: %v %v", h, err)
	}
	m, err := c.GetMetadata(t.Context(), &analyzerv1.GetMetadataRequest{})
	if err != nil || m.GetName() != "Trivy" || !slices.Contains(m.GetSupportedEcosystems(), "npm") {
		t.Fatalf("metadata: %v %v", m, err)
	}
	r, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{ScanId: "smoke", Components: []*analyzerv1.Component{lodash, openssl}})
	if err != nil {
		t.Fatal(err)
	}
	var fixed, system bool
	for _, f := range r.GetFindings() {
		fixed = fixed || f.GetVulnerabilityId() == "CVE-2021-23337" && f.GetAffectedComponentRef() == lodash.Ref && f.GetFixedVersion() != "" && f.GetSeverity() == "high"
		system = system || f.GetAffectedComponentRef() == openssl.Ref
	}
	if !fixed || !system {
		t.Fatalf("lodash's CVE-2021-23337: %v, something in Debian's openssl: %v, of %d findings", fixed, system, len(r.GetFindings()))
	}
	t.Logf("%s; %s; %d findings", h.GetMessage(), m.GetVersion(), len(r.GetFindings()))
}
