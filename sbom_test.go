package main

import (
	"encoding/json"
	"net/url"
	"testing"

	analyzerv1 "github.com/rampart-aspm/trivy-analyzer/api/analyzer/v1"
)

// one builds the document of one package and returns it as Trivy would read it: the component, and the operating system if there is one.
func one(t *testing.T, c *analyzerv1.Component) (cdxComponent, *cdxComponent, counts) {
	t.Helper()
	docs, n, err := buildDocuments([]*analyzerv1.Component{c})
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) == 0 {
		return cdxComponent{}, nil, n
	}
	var d struct{ Components []cdxComponent }
	if err := json.Unmarshal(docs[0].json, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Components) == 2 {
		return d.Components[0], &d.Components[1], n
	}
	return d.Components[0], nil, n
}

func props(c cdxComponent) map[string]string {
	m := map[string]string{}
	for _, p := range c.Properties {
		m[p.Name[len("aquasecurity:trivy:"):]] = p.Value
	}
	return m
}

func TestTheDistributionIsNamedAsTrivyNamesIt(t *testing.T) {
	for _, tc := range []struct{ namespace, distro, family, version string }{
		{"debian", "debian-12", "debian", "12"},
		{"debian", "debian-12.5", "debian", "12.5"},
		{"debian", "debian-bookworm", "debian", "12"},
		{"debian", "bookworm", "debian", "12"},
		{"ubuntu", "ubuntu-22.04", "ubuntu", "22.04"},
		{"alpine", "alpine-3.20.1", "alpine", "3.20.1"},
		{"alpine", "3.20.1", "alpine", "3.20.1"},
		{"wolfi", "wolfi", "wolfi", "20230201"},
		{"wolfi", "wolfi-20230201", "wolfi", "20230201"},
		{"chainguard", "chainguard", "chainguard", "20230201"},
		{"redhat", "rhel-9.4", "redhat", "9.4"},
		{"redhat", "redhat-9.4", "redhat", "9.4"},
		{"centos", "centos-7", "centos", "7"},
		{"rocky", "rocky-9.3", "rocky", "9.3"},
		{"almalinux", "almalinux-9.3", "alma", "9.3"},
		{"alma", "alma-9.3", "alma", "9.3"},
		{"ol", "ol-9.4", "oracle", "9.4"},
		{"amzn", "amzn-2023", "amazon", "2023"},
		{"sles", "sles-15.5", "sles", "15.5"},
		{"opensuse", "opensuse-leap-15.5", "opensuse-leap", "15.5"},
		{"opensuse", "opensuse-tumbleweed-20240101", "opensuse-tumbleweed", "20240101"},
		{"photon", "photon-5.0", "photon", "5.0"},
		{"azurelinux", "azurelinux-3.0", "azurelinux", "3.0"},
		{"mariner", "mariner-2.0", "cbl-mariner", "2.0"},
	} {
		f, v, ok := distroOf(tc.namespace, url.Values{"distro": {tc.distro}})
		if !ok || f != tc.family || v != tc.version {
			t.Errorf("%s: %q %q %v, want %q %q", tc.distro, f, v, ok, tc.family, tc.version)
		}
	}
	// Trivy answers nothing for these, without an error. They must be counted as skipped, not sent.
	for _, d := range []string{"", "debian", "alpine", "fedora-40", "arch", "gentoo-2.15", "centos-9", "centos-10", "nixos-24.05", "-", "12"} {
		if f, v, ok := distroOf("unknown", url.Values{"distro": {d}}); ok {
			t.Errorf("%q was read as %q %q", d, f, v)
		}
	}
}

func TestTheSourcePackageIsReadFromUpstream(t *testing.T) {
	for _, tc := range []struct {
		typ, upstream string
		want          source
	}{
		{"apk", "openssl", source{name: "openssl"}},
		{"deb", "openssl@3.0.11-1~deb12u2", source{name: "openssl", version: "3.0.11-1~deb12u2"}},
		{"deb", "gcc-12@12.2.0-14+deb12u1", source{name: "gcc-12", version: "12.2.0-14+deb12u1"}},
		{"rpm", "openssl-3.0.7-24.el9.src.rpm", source{"openssl", "3.0.7", "24.el9"}},
		{"rpm", "python3.11-setuptools-65.5.1-2.el9.src.rpm", source{"python3.11-setuptools", "65.5.1", "2.el9"}},
		{"rpm", "openssl", source{}}, // not a file name: not guessed at
		{"rpm", "openssl.src.rpm", source{}},
		{"rpm", "openssl-3.src.rpm", source{}},
		{"deb", "", source{}},
	} {
		if got := sourceOf(tc.typ, url.Values{"upstream": {tc.upstream}}); got != tc.want {
			t.Errorf("%s %q: %+v, want %+v", tc.typ, tc.upstream, got, tc.want)
		}
	}
}

func TestSystemPackages(t *testing.T) {
	c, os, _ := one(t, &analyzerv1.Component{Name: "libssl3", Version: "3.0.11-1~deb12u2",
		Purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl"})
	if c.Purl != "pkg:deb/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl" {
		t.Errorf("Trivy leaves out a package whose namespace it does not know: %s", c.Purl)
	}
	if c.Group != "" || c.Name != "libssl3" || props(c)["SrcName"] != "openssl" || os == nil || os.Name != "debian" || os.Version != "12" {
		t.Errorf("deb: %+v %+v", c, os)
	}
	// a plus sign in a package URL is a plus sign, not a space
	c, _, _ = one(t, &analyzerv1.Component{Name: "libgcc-s1", Version: "12.2.0-14+deb12u1",
		Purl: "pkg:deb/debian/libgcc-s1@12.2.0-14+deb12u1?distro=debian-12&upstream=gcc-12@12.2.0-14+deb12u1"})
	if got := props(c)["SrcVersion"]; got != "12.2.0-14+deb12u1" {
		t.Errorf("the source's version is %q", got)
	}
	c, os, _ = one(t, &analyzerv1.Component{Name: "openssl-libs", Version: "1:3.0.7-24.el9",
		Purl: "pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?arch=x86_64&epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm&distro=rhel-9.3"})
	p := props(c)
	if p["SrcName"] != "openssl" || p["SrcVersion"] != "3.0.7" || p["SrcRelease"] != "24.el9" || p["SrcEpoch"] != "1" || os == nil || os.Name != "redhat" {
		t.Errorf("rpm: %+v %+v", p, os)
	}
	c, _, _ = one(t, &analyzerv1.Component{Name: "nodejs", Version: "1:16.20.2-3",
		Purl: "pkg:rpm/redhat/nodejs@16.20.2-3?epoch=1&distro=rhel-8.9&rpmmod=nodejs:16:8090020231019152822:a75119d5"})
	if got := props(c)["Modularitylabel"]; got != "nodejs:16:8090020231019152822:a75119d5" {
		t.Errorf("the module is %q", got)
	}
}

func TestAPackageOfAModuleWithoutItsStreamIsNotLookedUp(t *testing.T) {
	const v = "16.20.2-4.module%2Bel8.9.0%2B21536%2B8fdee1fb"
	for purl, want := range map[string]int{
		"pkg:rpm/redhat/nodejs@" + v + "?distro=rhel-8.9":                                      1,
		"pkg:rpm/almalinux/nodejs@16.20.2-3.module_el8.9.0+3731+490e3ce7?distro=almalinux-8.9": 1,
		"pkg:rpm/redhat/nodejs@" + v + "?distro=rhel-8.9&rpmmod=nodejs:16:80:a7":               0,
		"pkg:rpm/redhat/nodejs@" + v + "?distro=rhel-8.9&modularitylabel=nodejs:16:80:a7":      0,
		"pkg:rpm/redhat/bash@4.4.20-4.el8_6?distro=rhel-8.9":                                   0,
	} {
		docs, n, err := buildDocuments([]*analyzerv1.Component{{Ref: "a", Purl: purl}})
		if err != nil || n.noModule != want || n.skipped != 0 || len(docs) != 1-want {
			t.Errorf("%s: %+v, %d documents, %v", purl, n, len(docs), err)
		}
	}
	c, _, _ := one(t, &analyzerv1.Component{Name: "nodejs", Purl: "pkg:rpm/redhat/nodejs@" + v + "?distro=rhel-8.9&modularitylabel=nodejs:16:80:a7"})
	if got := props(c)["Modularitylabel"]; got != "nodejs:16:80:a7" {
		t.Errorf("the module is %q", got)
	}
}

func TestAGoModuleKeepsTheEndOfItsPath(t *testing.T) {
	for _, tc := range []struct{ name, purl, group, want string }{
		{"github.com/golang-jwt/jwt/v4", "pkg:golang/github.com/golang-jwt/jwt@v4.5.0#v4", "github.com/golang-jwt", "jwt/v4"},
		{"github.com/golang-jwt/jwt/v4", "pkg:golang/github.com/golang-jwt/jwt@v4.5.0", "github.com/golang-jwt", "jwt/v4"}, // the subpath was lost
		{"github.com/golang-jwt/jwt/v4", "pkg:golang/github.com/golang-jwt/jwt/v4@v4.5.0", "github.com/golang-jwt/jwt", "v4"},
		{"jwt", "pkg:golang/github.com/golang-jwt/jwt@v3.2.2", "github.com/golang-jwt", "jwt"},
		{"stdlib", "pkg:golang/stdlib@1.22.3", "", "stdlib"},
	} {
		if c, _, _ := one(t, &analyzerv1.Component{Name: tc.name, Version: "1", Purl: tc.purl}); c.Group != tc.group || c.Name != tc.want {
			t.Errorf("%s: group %q name %q", tc.purl, c.Group, c.Name)
		}
	}
}

func TestWhatCannotBeLookedUpIsCounted(t *testing.T) {
	for purl, want := range map[string]counts{
		"":                                       {skipped: 1},
		"lodash@4":                               {skipped: 1},
		"pkg:npm":                                {skipped: 1},
		"pkg:npm/":                               {skipped: 1},
		"pkg:npm/lodash":                         {skipped: 1}, // no version anywhere
		"pkg:npm/@types/node":                    {skipped: 1}, // the @ is the scope's
		"pkg:deb/debian/zlib1g@1":                {skipped: 1}, // no release
		"pkg:rpm/fedora/bash@5?distro=fedora-40": {skipped: 1},
		"pkg:github/actions/checkout@v4":         {unsupported: 1},
		"pkg:oci/app@sha256:00":                  {unsupported: 1},
		"pkg:conda/numpy@1.26":                   {unsupported: 1}, // Trivy reads it and has no advisories for it
		"pkg:npm/lodash@4.17.20":                 {},
	} {
		docs, n, err := buildDocuments([]*analyzerv1.Component{{Ref: "a", Purl: purl}})
		if err != nil || n != want || len(docs) != 1-want.skipped-want.unsupported {
			t.Errorf("%q: %+v, %d documents, %v; want %+v", purl, n, len(docs), err, want)
		}
	}
	if docs, n, err := buildDocuments(nil); err != nil || len(docs) != 0 || n != (counts{}) {
		t.Errorf("an SBOM with nothing in it: %v %v %v", docs, n, err)
	}
}

func TestTheVersionOfThePurlIsUsedWhenTheComponentHasNone(t *testing.T) {
	if c, _, _ := one(t, &analyzerv1.Component{Name: "x", Purl: "pkg:npm/lodash@4.17.20"}); c.Version != "4.17.20" {
		t.Errorf("version %q", c.Version)
	}
}

func TestTwoReleasesAreTwoFiles(t *testing.T) {
	docs, _, err := buildDocuments([]*analyzerv1.Component{
		{Ref: "a", Version: "1", Purl: "pkg:deb/debian/a@1?distro=debian-11"},
		{Ref: "b", Version: "1", Purl: "pkg:deb/debian/b@1?distro=debian-12"},
		{Ref: "c", Version: "1", Purl: "pkg:deb/debian/c@1?distro=debian-12"},
	})
	if err != nil || len(docs) != 2 || len(docs[0].refs) != 1 || len(docs[1].refs) != 2 {
		t.Fatalf("%d documents: %v", len(docs), err)
	}
}

// The binary of a program built from a checkout: Syft writes v0.0.0 with the commit's date for its own module.
func TestACheckoutHasNoVersion(t *testing.T) {
	const pseudo = "v0.0.0-20230424133805-bb4eb32b1c22"
	for purl, skipped := range map[string]int{
		"pkg:golang/github.com/traefik/traefik/v2@" + pseudo:      1,
		"pkg:golang/github.com/traefik/traefik@" + pseudo + "#v2": 1,
		"pkg:golang/github.com/some/v12@" + pseudo:                1,
		"pkg:golang/golang.org/x/net@" + pseudo:                   0, // a module that had no release yet: its fixes are written the same way
		"pkg:golang/github.com/traefik/traefik/v2@v2.10.0":        0,
		"pkg:golang/github.com/acme/ipv6@" + pseudo:               0,
		"pkg:npm/v2@0.0.0-20230424":                               0,
	} {
		docs, n, err := buildDocuments([]*analyzerv1.Component{{Ref: "a", Purl: purl}})
		if err != nil || n.skipped != skipped || len(docs) != 1-skipped {
			t.Errorf("%s: %+v, %d documents, %v", purl, n, len(docs), err)
		}
	}
}

func TestTheNamespaceOfASystemPackageIsLeftOut(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:rpm/almalinux/rpm@4.16.1.3-1.el9?distro=almalinux-9.3&upstream=a/b": "pkg:rpm/rpm@4.16.1.3-1.el9?distro=almalinux-9.3&upstream=a/b",
		"pkg:rpm/rpm@4.16":    "pkg:rpm/rpm@4.16",
		"pkg:rpm/a/b/c@1#d/e": "pkg:rpm/c@1#d/e",
		"pkg:rpm":             "pkg:rpm",
		"":                    "",
	} {
		if got := withoutNamespace(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func FuzzSplitPurl(f *testing.F) {
	for _, s := range []string{"pkg:npm/%40types/node@1?a=b#c", "pkg:deb/debian/x@1:2+b?distro=debian-12", "pkg:/@", "pkg:a/%zz@%", "#?@/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if p, ok := splitPurl(s); ok && (p.name == "" && s != "" && p.typ == "") {
			t.Fatalf("%q was accepted as %+v", s, p)
		}
		if _, _, err := buildDocuments([]*analyzerv1.Component{{Purl: s, Version: "1"}}); err != nil {
			t.Fatal(err)
		}
	})
}
