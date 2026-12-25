package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

// The package types Trivy 0.77.0 has advisories for (pkg/detector/library/driver.go). Conda is left out: Trivy reads it and has no advisories
// for it, so it would come back as clean. Anything else (GitHub Actions, OCI images, generic) is left out too, and all of it is counted.
var libraryTypes = map[string]bool{
	"npm": true, "pypi": true, "golang": true, "maven": true, "nuget": true, "gem": true, "composer": true, "cargo": true,
	"conan": true, "hex": true, "pub": true, "swift": true, "cocoapods": true, "bitnami": true, "julia": true,
}
var osTypes = map[string]bool{"apk": true, "deb": true, "rpm": true}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type cdxComponent struct {
	BOMRef     string     `json:"bom-ref"`
	Type       string     `json:"type"`
	Group      string     `json:"group,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Purl       string     `json:"purl,omitempty"`
	Properties []property `json:"properties,omitempty"`
}
type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// document is the CycloneDX file for one distribution (or for the libraries), with the way back from its references to Rampart's.
type document struct {
	name string // what it holds, for the log
	json []byte
	refs map[string]string // bom-ref in the file -> Component.ref
}

// counts says what happened to the components. Skipped could not be looked up: no package URL, no version, or a system package that does not
// say its release. Unsupported is what Trivy has no advisories for. NoModule is a package of a module stream that does not say which one. None is
// guessed at.
type counts struct{ skipped, unsupported, noModule int }

// buildDocuments writes the components as CycloneDX: the libraries in one file, the system packages in one file for each distribution, because
// a file can name one operating system.
func buildDocuments(comps []*analyzerv1.Component) (docs []document, n counts, err error) {
	type group struct {
		os, version string
		comps       []cdxComponent
		refs        map[string]string
	}
	groups, order := map[string]*group{}, []string{}
	for i, c := range comps {
		p, ok := splitPurl(c.GetPurl())
		if !ok || p.version == "" && c.GetVersion() == "" {
			n.skipped++
			continue
		}
		key, osName, osVersion := "", "", ""
		switch {
		case libraryTypes[p.typ]:
		case osTypes[p.typ]:
			if osName, osVersion, ok = distroOf(p.namespace, p.q); !ok {
				n.skipped++
				continue
			}
			if p.typ == "rpm" && moduleOf(p) == "" && (strings.Contains(p.version, ".module") || strings.Contains(c.GetVersion(), ".module")) {
				n.noModule++
				continue
			}
			// The package manager is in the key: Trivy refuses a file with two of them.
			key = p.typ + "/" + osName + "-" + osVersion
		default:
			n.unsupported++
			continue
		}
		cc := component(p, c)
		if p.typ == "golang" && notAVersion(cc) {
			n.skipped++
			continue
		}
		g := groups[key]
		if g == nil {
			g = &group{os: osName, version: osVersion, refs: map[string]string{}}
			groups[key], order = g, append(order, key)
		}
		cc.BOMRef = fmt.Sprintf("c%d", i)
		g.comps, g.refs[cc.BOMRef] = append(g.comps, cc), refOf(c)
	}
	for _, key := range order {
		g := groups[key]
		all := make([]string, len(g.comps))
		for i, c := range g.comps {
			all[i] = c.BOMRef
		}
		deps := []cdxDependency{{Ref: "root", DependsOn: all}}
		if g.os != "" {
			deps = []cdxDependency{{Ref: "root", DependsOn: []string{"os"}}, {Ref: "os", DependsOn: all}}
			g.comps = append(g.comps, cdxComponent{BOMRef: "os", Type: "operating-system", Name: g.os, Version: g.version})
		}
		b, merr := json.Marshal(map[string]any{
			"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
			"metadata":     map[string]any{"component": cdxComponent{BOMRef: "root", Type: "application", Name: "sbom"}},
			"components":   g.comps,
			"dependencies": deps,
		})
		if merr != nil {
			return nil, n, merr
		}
		name := "the libraries"
		if key != "" {
			name = key
		}
		docs = append(docs, document{name: name, json: b, refs: g.refs})
	}
	return docs, n, nil
}

// component is one package as Trivy wants it. The name comes from the package URL: Rampart sends "node" for @types/node, and Trivy would match
// it as Node.js itself. Trivy joins the group and the name with a slash.
func component(p purl, c *analyzerv1.Component) cdxComponent {
	cc := cdxComponent{Type: "library", Group: p.namespace, Name: p.name, Version: c.GetVersion(), Purl: c.GetPurl()}
	if cc.Version == "" {
		cc.Version = p.version
	}
	if p.typ == "golang" {
		// A tool may put the end of a module's path in the subpath: github.com/golang-jwt/jwt/v4 is .../golang-jwt/jwt@v4.5.0#v4. Without it
		// the module is another one, with other advisories.
		if p.subpath != "" {
			cc.Name += "/" + p.subpath
		} else if rest, ok := strings.CutPrefix(c.GetName(), p.namespace+"/"+p.name+"/"); ok && p.namespace != "" {
			cc.Name += "/" + rest
		}
	}
	if !osTypes[p.typ] {
		return cc
	}
	cc.Group = "" // the distribution, not a part of the name
	cc.Purl = withoutNamespace(cc.Purl)
	set := func(name, value string) {
		if value != "" {
			cc.Properties = append(cc.Properties, property{"aquasecurity:trivy:" + name, value})
		}
	}
	src := sourceOf(p.typ, p.q)
	set("SrcName", src.name)
	set("SrcVersion", src.version)
	set("SrcRelease", src.release)
	if src.name != "" && p.typ == "rpm" {
		set("SrcEpoch", p.q.Get("epoch")) // the file name of a source RPM leaves it out
	}
	set("Modularitylabel", moduleOf(p))
	return cc
}

// moduleOf is the module stream a package of RHEL 8 and its relatives was built for, such as nodejs:16:8090020240315081818:a75119d5. Its advisories
// are those of the stream. Without it Trivy reads those of the package that is in no module, which are others: it misses some and invents some.
func moduleOf(p purl) string {
	if m := p.q.Get("modularitylabel"); m != "" { // as Trivy writes it
		return m
	}
	return p.q.Get("rpmmod") // as the package URL specification has it
}

var majorSuffix = regexp.MustCompile(`(?:^|/)v([2-9]|[1-9][0-9]+)$`)

// notAVersion is true for v0.0.0-<date>-<commit> on a Go module whose path ends in /v2 or later. Go gives such a module v2 versions only
// (go.dev/ref/mod, major version suffixes), so a tool wrote it for a program built from a checkout, whose version the file does not say.
// Compared as a version it is older than every fix, and the program would have every vulnerability it ever had.
func notAVersion(c cdxComponent) bool {
	return majorSuffix.MatchString(c.Name) && strings.HasPrefix(strings.TrimPrefix(c.Version, "v"), "0.0.0-")
}

// withoutNamespace takes the distribution out of the package URL of a system package. Trivy leaves out, with a line in its log and no error, the
// packages whose namespace is not its own name for the distribution (pkg/fanal/applier/docker.go, purlMatchesOS): almalinux for alma, ol for
// oracle, amzn for amazon, mariner for cbl-mariner, sles for suse. It keeps those that have none, and the file names the distribution.
func withoutNamespace(s string) string {
	end := len(s)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		end = i
	}
	first, last := strings.Index(s[:end], "/"), strings.LastIndex(s[:end], "/")
	if first < 0 {
		return s
	}
	return s[:first] + s[last:]
}

// refOf is what a finding names its component by: the reference Rampart gave, else the package URL.
func refOf(c *analyzerv1.Component) string {
	if c.GetRef() != "" {
		return c.GetRef()
	}
	return c.GetPurl()
}

// purl is a package URL in parts, decoded.
type purl struct {
	typ, namespace, name, version, subpath string
	q                                      url.Values
}

// splitPurl reads a package URL. ok is false for what is not one.
func splitPurl(s string) (p purl, ok bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "pkg:")
	if !ok {
		return purl{}, false
	}
	decode := func(s string) string {
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}
		return s
	}
	rest, subpath, _ := strings.Cut(rest, "#")
	path, query, _ := strings.Cut(rest, "?")
	// Not url.ParseQuery: in a package URL a plus sign is a plus sign, and versions have them (upstream=gcc@12.2.0+dfsg).
	p.q = url.Values{}
	for _, kv := range strings.Split(query, "&") {
		if k, v, found := strings.Cut(kv, "="); found {
			p.q.Add(strings.ToLower(k), decode(v))
		}
	}
	p.subpath = decode(strings.Trim(subpath, "/"))
	path = strings.Trim(path, "/")
	if i := strings.LastIndex(path, "@"); i > strings.LastIndex(path, "/")+1 {
		p.version, path = decode(path[i+1:]), path[:i]
	}
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[len(parts)-1] == "" {
		return purl{}, false
	}
	for i := range parts {
		parts[i] = decode(parts[i])
	}
	p.typ, p.namespace, p.name = strings.ToLower(parts[0]), strings.Join(parts[1:len(parts)-1], "/"), parts[len(parts)-1]
	return p, true
}
