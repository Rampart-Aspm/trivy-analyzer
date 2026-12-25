package main

import (
	"encoding/json"
	"testing"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

func TestBuildDocuments(t *testing.T) {
	docs, skipped, err := buildDocuments([]*analyzerv1.Component{
		{Ref: "a", Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20"},
		{Ref: "b", Name: "bash", Version: "5.3-r15", Purl: "pkg:apk/wolfi/bash@5.3-r15?arch=x86_64&distro=wolfi"},
		{Ref: "c", Name: "libssl3", Version: "3.3.0-r0", Purl: "pkg:apk/alpine/libssl3@3.3.0-r0?distro=alpine-3.20.1&upstream=openssl"},
		{Ref: "d", Name: "checkout", Version: "v4", Purl: "pkg:github/actions/checkout@v4"},
		{Ref: "e", Name: "zlib", Version: "1", Purl: "pkg:deb/debian/zlib@1"}, // no release: cannot be matched
	})
	if err != nil || len(docs) != 3 || skipped != (counts{skipped: 1, unsupported: 1}) {
		t.Fatalf("docs=%d skipped=%+v err=%v", len(docs), skipped, err)
	}
	if docs[0].refs["c0"] != "a" || docs[1].refs["c1"] != "b" || docs[2].refs["c2"] != "c" {
		t.Fatalf("references are not kept: %v %v %v", docs[0].refs, docs[1].refs, docs[2].refs)
	}
	var d struct{ Components []cdxComponent }
	if err := json.Unmarshal(docs[2].json, &d); err != nil {
		t.Fatal(err)
	}
	if d.Components[0].Properties[0].Value != "openssl" || d.Components[1].Name != "alpine" || d.Components[1].Version != "3.20.1" {
		t.Fatalf("%+v", d.Components)
	}
}

func TestFindings(t *testing.T) {
	var r report
	if err := json.Unmarshal([]byte(`{"Results":[{"Vulnerabilities":[
	 {"VulnerabilityID":"CVE-1","Severity":"HIGH","SeveritySource":"ghsa","CweIDs":["CWE-79"],"FixedVersion":"2","PkgIdentifier":{"BOMRef":"c0"},
	  "CVSS":{"nvd":{"V3Score":9.8,"V3Vector":"N"},"ghsa":{"V3Score":7.5,"V3Vector":"G"}}},
	 {"VulnerabilityID":"CVE-1","Severity":"HIGH","PkgIdentifier":{"BOMRef":"c0"}}]}]}`), &r); err != nil {
		t.Fatal(err)
	}
	fs, err := findings(&r, map[string]string{"c0": "a"})
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %v", fs, err)
	}
	if f := fs[0]; f.AffectedComponentRef != "a" || f.Severity != "high" || f.CvssScore != 7.5 || f.Cwes[0] != 79 || f.Title != "CVE-1" {
		t.Fatalf("%+v", f)
	}
	if _, err := findings(&r, map[string]string{}); err == nil {
		t.Fatal("an unknown component must be an error")
	}
}

func TestNameComesFromThePurl(t *testing.T) {
	for purl, want := range map[string][2]string{
		"pkg:npm/%40types/node@26.6.12":                   {"@types", "node"},
		"pkg:npm/lodash@4.17.20":                          {"", "lodash"},
		"pkg:golang/github.com/acme/lib@v4.2.3#v4":        {"github.com/acme", "lib/v4"},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2": {"org.apache.logging.log4j", "log4j-core"},
		"pkg:apk/wolfi/bash@5.3-r15?distro=wolfi":         {"", "bash"},
		"pkg:apk/wolfi/libstdc%2B%2B@16-r0?distro=wolfi":  {"", "libstdc++"},
	} {
		docs, _, err := buildDocuments([]*analyzerv1.Component{{Ref: "a", Name: "x", Version: "1", Purl: purl}})
		if err != nil || len(docs) != 1 {
			t.Fatalf("%s: %v %v", purl, docs, err)
		}
		var d struct{ Components []cdxComponent }
		if err := json.Unmarshal(docs[0].json, &d); err != nil {
			t.Fatal(err)
		}
		if c := d.Components[0]; c.Group != want[0] || c.Name != want[1] {
			t.Errorf("%s: group %q name %q", purl, c.Group, c.Name)
		}
	}
}
