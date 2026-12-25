//go:build live

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

// TestLiveAgainstTrivyItself compares a running analyzer (LIVE_ADDR) with `trivy image`. LIVE_DIR holds, for each image, <name>.sbom.json
// (CycloneDX, written by another tool) and <name>.trivy.json (Trivy's own scan of the image): scripts/live.sh makes both. What Trivy finds in
// the image and the analyzer does not is a miss, for every package the SBOM lists.
func TestLiveAgainstTrivyItself(t *testing.T) {
	addr, dir := os.Getenv("LIVE_ADDR"), os.Getenv("LIVE_DIR")
	files, _ := filepath.Glob(filepath.Join(dir, "*.sbom.json"))
	if addr == "" || len(files) == 0 {
		t.Fatal("LIVE_ADDR and LIVE_DIR are required")
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(maxMessageBytes), grpc.MaxCallRecvMsgSize(maxMessageBytes)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c := analyzerv1.NewAnalyzerServiceClient(conn)
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".sbom.json")
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			var doc struct{ Components []cdxComponent }
			read(t, file, &doc)
			req, byRef, listed := &analyzerv1.AnalyzeRequest{ScanId: name}, map[string]string{}, map[string]bool{}
			versions := map[string]bool{}
			for _, k := range doc.Components {
				// Syft keeps the module stream beside the package URL. Put in it, as the specification has it, it must give Trivy's answer.
				for _, prop := range k.Properties {
					if prop.Name == "syft:metadata:modularityLabel" && !strings.Contains(k.Purl, "rpmmod=") {
						k.Purl += "&rpmmod=" + prop.Value
					}
				}
				req.Components = append(req.Components, &analyzerv1.Component{Ref: k.BOMRef, Name: k.Name, Version: k.Version, Purl: k.Purl})
				if p, ok := splitPurl(k.Purl); ok {
					n := key(component(p, &analyzerv1.Component{Name: k.Name}), p.typ)
					byRef[k.BOMRef], listed[n], versions[n+" "+k.Version] = n, true, true
				}
			}
			res, err := c.Analyze(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, f := range res.GetFindings() {
				got[f.GetVulnerabilityId()+" "+byRef[f.GetAffectedComponentRef()]] = true
			}
			var direct struct {
				Results []struct {
					Class           string
					Vulnerabilities []struct{ VulnerabilityID, PkgName, InstalledVersion string }
				}
			}
			read(t, filepath.Join(dir, name+".trivy.json"), &direct)
			want, missing, unlisted := map[string]bool{}, []string{}, map[string]bool{}
			for _, r := range direct.Results {
				for _, v := range r.Vulnerabilities {
					n := strings.ToLower(v.PkgName)
					if !listed[n] {
						unlisted[n] = true
						continue
					}
					// The two tools may read another version from the same file: 11.2.0 for mssql-jdbc-11.2.0.jre11.jar. That is the SBOM's to say.
					if r.Class == "lang-pkgs" && !versions[n+" "+v.InstalledVersion] {
						unlisted[n+" "+v.InstalledVersion] = true
						continue
					}
					if k := v.VulnerabilityID + " " + n; !want[k] {
						if want[k] = true; !got[k] {
							missing = append(missing, k)
						}
					}
				}
			}
			var more []string
			for k := range got {
				if !want[k] {
					more = append(more, k)
				}
			}
			sort.Strings(missing)
			sort.Strings(more)
			t.Logf("components=%d trivy=%d analyzer=%d missing=%d more=%d not in the SBOM=%v metrics=%v", len(doc.Components), len(want), len(got), len(missing), len(more), keys(unlisted), res.GetExecutionMetrics())
			if len(more) > 0 {
				t.Logf("more: %v", more[:min(len(more), 12)])
			}
			if len(missing) > 0 {
				t.Errorf("missing: %v", missing[:min(len(missing), 12)])
			}
		})
	}
}

// key is a package's name as Trivy reports it.
func key(c cdxComponent, typ string) string {
	switch {
	case c.Group == "":
		return strings.ToLower(c.Name)
	case typ == "maven":
		return strings.ToLower(c.Group + ":" + c.Name)
	}
	return strings.ToLower(c.Group + "/" + c.Name)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func read(t *testing.T, file string, v any) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
}
