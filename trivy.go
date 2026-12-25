package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

type cvss struct {
	V2Score, V3Score, V40Score    float64
	V2Vector, V3Vector, V40Vector string
}
type vulnerability struct {
	VulnerabilityID, Title, Description, Severity, SeveritySource string
	FixedVersion, PrimaryURL, Status                              string
	CweIDs                                                        []string
	CVSS                                                          map[string]cvss
	PkgIdentifier                                                 struct{ BOMRef string }
}
type report struct {
	Results []struct {
		Packages []struct {
			Identifier struct{ BOMRef string }
		}
		Vulnerabilities []vulnerability
	}
}

// trivy runs the Trivy command line against a Trivy server, which holds the database.
type trivy struct {
	bin, server, tokenFile, tmp string
	http                        *http.Client
}

func (t *trivy) scan(ctx context.Context, sbom []byte) (*report, error) {
	dir, err := os.MkdirTemp(t.tmp, "scan-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	file := dir + "/sbom.cdx.json"
	if err := os.WriteFile(file, sbom, 0o600); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, t.bin, "sbom", "--server", t.server, "--scanners", "vuln", "--format", "json", "--list-all-pkgs", "--quiet", "--timeout", "10m",
		"--disable-telemetry", "--skip-version-check", "--cache-dir", dir+"/cache", file)
	cmd.Dir = dir // Trivy reads trivy.yaml and .trivyignore from where it runs
	cmd.Env = append(os.Environ(), "HOME="+dir, "TMPDIR="+dir)
	if t.tokenFile != "" {
		tok, err := os.ReadFile(t.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("reading the Trivy server token: %w", err)
		}
		cmd.Env = append(cmd.Env, "TRIVY_TOKEN="+strings.TrimSpace(string(tok)))
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return nil, fmt.Errorf("trivy: %w: %s", err, msg)
	}
	var r report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		return nil, fmt.Errorf("trivy's answer is not JSON: %w", err)
	}
	return &r, nil
}

// unread counts the components that Trivy did not take from the file, and so did not look up. Trivy says nothing about them itself.
func unread(r *report, refs map[string]string) int {
	read := map[string]bool{}
	for _, res := range r.Results {
		for _, p := range res.Packages {
			if _, sent := refs[p.Identifier.BOMRef]; sent {
				read[p.Identifier.BOMRef] = true
			}
		}
	}
	return len(refs) - len(read)
}

// noFix says what a distribution decided about a vulnerability it has not fixed.
var noFix = map[string]string{
	"will_not_fix": "The distribution will not fix it in this release.",
	"fix_deferred": "The distribution has put the fix off.",
	"end_of_life":  "The release is past its end of life and gets no fix: move to a newer one.",
}

// score picks the CVSS of the source Trivy took the severity from, then NVD, then any other, the newest version first.
func score(v vulnerability) (float64, string) {
	sources := []string{v.SeveritySource, "nvd", "ghsa", "redhat"}
	rest := make([]string, 0, len(v.CVSS))
	for s := range v.CVSS {
		rest = append(rest, s)
	}
	sort.Strings(rest)
	for _, s := range append(sources, rest...) {
		c, ok := v.CVSS[s]
		switch {
		case !ok:
		case c.V3Score > 0:
			return c.V3Score, c.V3Vector
		case c.V40Score > 0:
			return c.V40Score, c.V40Vector
		case c.V2Score > 0:
			return c.V2Score, c.V2Vector
		}
	}
	return 0, ""
}

// findings turns a report into Rampart's findings. A vulnerability whose component is not one that was sent is an error, not a silent loss.
func findings(r *report, refs map[string]string) ([]*analyzerv1.Finding, error) {
	var out []*analyzerv1.Finding
	seen := map[string]bool{}
	for _, res := range r.Results {
		for _, v := range res.Vulnerabilities {
			ref, ok := refs[v.PkgIdentifier.BOMRef]
			if !ok {
				return nil, fmt.Errorf("trivy reported %s for an unknown component %q", v.VulnerabilityID, v.PkgIdentifier.BOMRef)
			}
			if key := v.VulnerabilityID + "\x00" + ref; seen[key] {
				continue
			} else {
				seen[key] = true
			}
			f := &analyzerv1.Finding{
				VulnerabilityId: v.VulnerabilityID, Title: v.Title, Severity: strings.ToLower(v.Severity), AffectedComponentRef: ref,
				FixedVersion: v.FixedVersion, Description: v.Description, SourceAdvisoryUrl: v.PrimaryURL,
			}
			if f.Title == "" {
				f.Title = v.VulnerabilityID
			}
			f.CvssScore, f.CvssVector = score(v)
			for _, c := range v.CweIDs {
				if n, err := strconv.ParseInt(strings.TrimPrefix(c, "CWE-"), 10, 32); err == nil {
					f.Cwes = append(f.Cwes, int32(n))
				}
			}
			if f.Recommendation = noFix[v.Status]; v.FixedVersion != "" {
				f.Recommendation = "Upgrade to " + v.FixedVersion
			}
			out = append(out, f)
		}
	}
	return out, nil
}
