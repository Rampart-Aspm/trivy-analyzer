package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

// The test program stands in for the trivy command: started with FAKE_TRIVY set it behaves as one, and notes how it was called.
func TestMain(m *testing.M) {
	mode := os.Getenv("FAKE_TRIVY")
	if mode == "" {
		os.Exit(m.Run())
	}
	file := os.Args[len(os.Args)-1]
	sbom, _ := os.ReadFile(file)
	if log := os.Getenv("FAKE_LOG"); log != "" {
		cwd, _ := os.Getwd()
		b, _ := json.Marshal(call{Args: os.Args[1:], Token: os.Getenv("TRIVY_TOKEN"), Home: os.Getenv("HOME"), Dir: cwd, SBOM: string(sbom)})
		f, _ := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		_, _ = fmt.Fprintf(f, "%s\n", b)
		_ = f.Close()
	}
	switch mode {
	case "one", "half", "none": // a vulnerability in every package of the file; half: only the first was read; none: nothing was
		var d struct{ Components []cdxComponent }
		_ = json.Unmarshal(sbom, &d)
		var vs, ps []string
		for _, c := range d.Components {
			if c.Type == "library" && (mode == "one" || mode == "half" && len(ps) == 0) {
				ps = append(ps, fmt.Sprintf(`{"Name":"x","Identifier":{"BOMRef":%q}}`, c.BOMRef))
				vs = append(vs, fmt.Sprintf(`{"VulnerabilityID":"CVE-2021-23337","Severity":"HIGH","PkgIdentifier":{"BOMRef":%q}}`, c.BOMRef))
			}
		}
		fmt.Printf(`{"Results":[{"Packages":[%s],"Vulnerabilities":[%s]}]}`, strings.Join(ps, ","), strings.Join(vs, ","))
	case "fail-deb": // the libraries are answered, the system packages are not
		if strings.Contains(string(sbom), "operating-system") {
			fmt.Fprint(os.Stderr, "FATAL the database is locked")
			os.Exit(1)
		}
		fmt.Print(`{"Results":[{"Packages":[{"Identifier":{"BOMRef":"c0"}}]}]}`)
	case "garbage":
		fmt.Print("not json")
	case "stranger":
		fmt.Print(`{"Results":[{"Packages":[{"Identifier":{"BOMRef":"c0"}},{"Identifier":{"BOMRef":"c1"}}],"Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgIdentifier":{"BOMRef":"nobody"}}]}]}`)
	case "slow":
		time.Sleep(30 * time.Second)
	}
	os.Exit(0)
}

type call struct {
	Args             []string
	Token, Home, Dir string
	SBOM             string
}

const dbAnswer = `{"Version":"0.77.0","VulnerabilityDB":{"Version":2,"NextUpdate":"2026-12-26T01:16:22Z","UpdatedAt":"2026-12-25T01:16:22Z","DownloadedAt":"2026-12-25T06:22:03Z"}}`

// start runs the analyzer on a loopback port, as main builds it, with the stand-in for the command and an HTTP server that answers /version.
func start(t *testing.T, mode, versionAnswer string, change func(*server)) (analyzerv1.AnalyzerServiceClient, func() []call) {
	t.Helper()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" || versionAnswer == "" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, versionAnswer)
	}))
	t.Cleanup(web.Close)
	calls := filepath.Join(t.TempDir(), "calls")
	t.Setenv("FAKE_TRIVY", mode)
	t.Setenv("FAKE_LOG", calls)
	s := newServer(&trivy{bin: os.Args[0], server: web.URL, tmp: t.TempDir(), http: web.Client()}, 2, slog.New(slog.DiscardHandler))
	s.now = func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) }
	if change != nil {
		change(s)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(maxMessageBytes), grpc.MaxSendMsgSize(maxMessageBytes))
	analyzerv1.RegisterAnalyzerServiceServer(srv, s)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(maxMessageBytes), grpc.MaxCallRecvMsgSize(maxMessageBytes)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return analyzerv1.NewAnalyzerServiceClient(conn), func() []call {
		b, _ := os.ReadFile(calls)
		var out []call
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var c call
			if json.Unmarshal([]byte(l), &c) == nil {
				out = append(out, c)
			}
		}
		return out
	}
}

var lodash = &analyzerv1.Component{Ref: "pkg-lodash", Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"}
var openssl = &analyzerv1.Component{Ref: "pkg-ssl", Name: "libssl3", Version: "3.0.11-1", Purl: "pkg:deb/debian/libssl3@3.0.11-1?distro=debian-12&upstream=openssl"}

func TestTheContractOverARealGRPCConnection(t *testing.T) {
	c, calls := start(t, "one", dbAnswer, nil)
	h, err := c.HealthCheck(t.Context(), &analyzerv1.HealthCheckRequest{})
	if err != nil || h.Status != analyzerv1.HealthCheckResponse_SERVING || h.Message != "Trivy 0.77.0, database of 2026-12-25 01:16 UTC" {
		t.Fatalf("health: %v %v", h, err)
	}
	m, err := c.GetMetadata(t.Context(), &analyzerv1.GetMetadataRequest{})
	if err != nil || m.Name != "Trivy" || m.Version != "dev (Trivy 0.77.0, database of 2026-12-25)" || len(m.SupportedEcosystems) != 18 {
		t.Fatalf("metadata: %v %v", m, err)
	}
	r, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{ScanId: "scan-1", Components: []*analyzerv1.Component{lodash, openssl, {Ref: "action", Purl: "pkg:github/actions/checkout@v4"}, {Ref: "file"}}})
	if err != nil {
		t.Fatal(err)
	}
	if r.ScanId != "scan-1" || len(r.Findings) != 2 || r.Findings[0].AffectedComponentRef != "pkg-lodash" || r.Findings[1].AffectedComponentRef != "pkg-ssl" {
		t.Fatalf("findings: %v", r)
	}
	for k, want := range map[string]string{"components_received": "4", "components_skipped": "1", "components_unsupported": "1", "vulnerabilities_found": "2",
		"trivy_scans": "2", "trivy_version": "0.77.0", "trivy_db_updated_at": "2026-12-25T01:16:22Z"} {
		if r.ExecutionMetrics[k] != want {
			t.Errorf("%s = %q, want %q", k, r.ExecutionMetrics[k], want)
		}
	}
	cs := calls()
	if len(cs) != 2 {
		t.Fatalf("trivy was run %d times", len(cs))
	}
	args := strings.Join(cs[0].Args, " ")
	if !strings.HasPrefix(args, "sbom --server http://127.0.0.1:") || !strings.Contains(args, "--scanners vuln --format json --list-all-pkgs") || cs[0].Token != "" {
		t.Errorf("args %q token %q", args, cs[0].Token)
	}
	if cs[0].Dir != cs[0].Home || cs[0].Dir == cs[1].Dir {
		t.Errorf("each scan has a directory of its own: %q %q", cs[0].Dir, cs[1].Dir)
	}
	if _, err := os.Stat(cs[0].Dir); !os.IsNotExist(err) {
		t.Error("the files of a scan stay behind")
	}
}

// An answer that is not complete must be an error: Rampart closes what an analyzer no longer reports.
func TestAFailureNeverLooksLikeNoFindings(t *testing.T) {
	both := []*analyzerv1.Component{lodash, openssl}
	for name, tc := range map[string]struct {
		mode, version string
		in            string
	}{
		"one of two scans fails":            {"fail-deb", dbAnswer, "the database is locked"},
		"Trivy read no package":             {"none", dbAnswer, "read none of the 1 components of the libraries"},
		"the answer is not JSON":            {"garbage", dbAnswer, "not JSON"},
		"a package that was not sent":       {"stranger", dbAnswer, "unknown component"},
		"the server has no database":        {"one", `{"Version":"0.77.0"}`, "no vulnerability database"},
		"the server is not a Trivy server":  {"one", `<html>`, "not a Trivy server"},
		"the server does not know the path": {"one", "", "404"},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := start(t, tc.mode, tc.version, nil)
			r, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{Components: both})
			if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), tc.in) {
				t.Fatalf("%v %v", r, err)
			}
			if h, err := c.HealthCheck(t.Context(), &analyzerv1.HealthCheckRequest{}); err != nil || (h.Status == analyzerv1.HealthCheckResponse_SERVING) != (tc.version == dbAnswer) {
				t.Errorf("health: %v %v", h, err)
			}
		})
	}
	t.Run("there is no trivy command", func(t *testing.T) {
		c, _ := start(t, "one", dbAnswer, func(s *server) { s.trivy.bin = "/nowhere/trivy" })
		if _, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{Components: both}); status.Code(err) != codes.Unavailable {
			t.Fatal(err)
		}
	})
}

func TestWhatTrivyDidNotReadIsCounted(t *testing.T) {
	c, _ := start(t, "half", dbAnswer, nil)
	r, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{lodash, {Ref: "b", Purl: "pkg:npm/b@1"}, {Ref: "c", Purl: "pkg:npm/c@1"}}})
	if err != nil || len(r.Findings) != 1 || r.ExecutionMetrics["components_not_read"] != "2" {
		t.Errorf("%v %v", r, err)
	}
}

func TestTheCallersDeadlineEndsTheScan(t *testing.T) {
	c, _ := start(t, "slow", dbAnswer, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 700*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := c.Analyze(ctx, &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{lodash}}); status.Code(err) != codes.DeadlineExceeded || time.Since(began) > 5*time.Second {
		t.Fatalf("%v after %s", err, time.Since(began))
	}
}

func TestACallWaitsForASlotAndGivesUpWithItsDeadline(t *testing.T) {
	c, calls := start(t, "one", dbAnswer, func(s *server) { s.slots = make(chan struct{}, 1); s.slots <- struct{}{} })
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := c.Analyze(ctx, &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{lodash}}); status.Code(err) != codes.DeadlineExceeded || len(calls()) != 0 {
		t.Fatalf("%v, %d scans", err, len(calls()))
	}
}

func TestTheTokenGoesInTheEnvironmentAndNotInTheArguments(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, calls := start(t, "one", dbAnswer, func(s *server) { s.trivy.tokenFile = file })
	if _, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{lodash}}); err != nil {
		t.Fatal(err)
	}
	if got := calls()[0]; got.Token != "s3cret" || strings.Contains(strings.Join(got.Args, " "), "s3cret") {
		t.Errorf("%+v", got)
	}
	_ = os.Remove(file)
	if _, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{lodash}}); status.Code(err) != codes.Unavailable {
		t.Errorf("a token that cannot be read: %v", err)
	}
}

func TestAnOldDatabaseIsSaid(t *testing.T) {
	c, _ := start(t, "one", dbAnswer, func(s *server) { s.now = func() time.Time { return time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC) } })
	if h, err := c.HealthCheck(t.Context(), &analyzerv1.HealthCheckRequest{}); err != nil || !strings.Contains(h.Message, "which is old") {
		t.Errorf("%v %v", h, err)
	}
}

func TestAnSBOMWithNothingToLookUpIsAnAnswer(t *testing.T) {
	c, calls := start(t, "one", dbAnswer, nil)
	r, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{{Ref: "x"}}})
	if err != nil || len(r.Findings) != 0 || r.ExecutionMetrics["components_skipped"] != "1" || len(calls()) != 0 {
		t.Errorf("%v %v", r, err)
	}
}

// A whole SBOM is more than gRPC's own limit of 4 MiB.
func TestALargeSBOM(t *testing.T) {
	c, _ := start(t, "one", dbAnswer, nil)
	var comps []*analyzerv1.Component
	for i := range 20000 {
		v := fmt.Sprintf("1.0.%d", i)
		comps = append(comps, &analyzerv1.Component{Ref: fmt.Sprintf("ref-%d-%s", i, strings.Repeat("x", 200)), Name: "p", Version: v, Purl: "pkg:npm/p@" + v})
	}
	r, err := c.Analyze(t.Context(), &analyzerv1.AnalyzeRequest{Components: comps})
	if err != nil || len(r.Findings) != 20000 {
		t.Fatalf("%d findings, %v", len(r.GetFindings()), err)
	}
}
