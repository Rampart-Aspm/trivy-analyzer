package main

import (
	"net/url"
	"strconv"
	"strings"
)

// trivyFamily is Trivy's name for a distribution, by the ID of /etc/os-release, which is what an SBOM tool writes in the `distro` qualifier.
// Trivy looks a distribution up by its own name and answers nothing, without an error, for a name it does not know. So a name that is not
// here is counted as not looked at, instead of being sent and read as clean. The names are those of Trivy 0.77.0 (pkg/fanal/types/const.go,
// and the drivers of pkg/detector/ospkg/detect.go).
var trivyFamily = map[string]string{
	"alpine": "alpine", "wolfi": "wolfi", "chainguard": "chainguard", "minimos": "minimos",
	"debian": "debian", "ubuntu": "ubuntu", "echo": "echo",
	"rhel": "redhat", "redhat": "redhat", "centos": "centos",
	"rocky": "rocky", "rocky-linux": "rocky", "rockylinux": "rocky",
	"almalinux": "alma", "alma": "alma",
	"ol": "oracle", "oracle": "oracle", "oraclelinux": "oracle",
	"amzn": "amazon", "amazon": "amazon", "amazonlinux": "amazon",
	"sles": "sles", "sle-micro": "slem", "sl-micro": "slem", "slem": "slem",
	"opensuse-leap": "opensuse-leap", "opensuse-tumbleweed": "opensuse-tumbleweed",
	"photon": "photon", "azurelinux": "azurelinux", "mariner": "cbl-mariner", "cbl-mariner": "cbl-mariner",
}

// rolling distributions have no releases. Trivy wants a version all the same, and does not compare it.
var rolling = map[string]bool{"wolfi": true, "chainguard": true, "minimos": true, "opensuse-tumbleweed": true}

// codenames are releases an SBOM may name by word. Trivy names them by number.
var codenames = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13",
	"bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04",
}

// distroOf reads the distribution of a system package from its package URL, as Trivy names it. ok is false when the package URL does not say
// which release it is, or names a distribution Trivy has no data for: nothing is guessed.
//
//	distro=debian-12.5       the ID and the version (Syft, and Trivy for deb and rpm)
//	distro=wolfi             a distribution without releases
//	distro=3.20.1            the version alone, with the ID in the namespace (Trivy for apk)
//	distro=debian-bookworm   a codename
func distroOf(namespace string, q url.Values) (family, version string, ok bool) {
	id, version := strings.ToLower(q.Get("distro")), ""
	if i := strings.LastIndex(id, "-"); i > 0 {
		if rest := id[i+1:]; startsWithDigit(rest) || codenames[rest] != "" {
			id, version = id[:i], rest
		}
	}
	if startsWithDigit(id) || codenames[id] != "" {
		id, version = strings.ToLower(namespace), id
	}
	if n := codenames[version]; n != "" {
		version = n
	}
	family, known := trivyFamily[id]
	switch {
	case !known:
		return "", "", false
	case rolling[family]:
		if version == "" {
			version = "20230201"
		}
	case version == "":
		return "", "", false
	case family == "centos":
		// From release 9 there is only CentOS Stream, which is not Red Hat's release and which Trivy has no data for.
		major, _, _ := strings.Cut(version, ".")
		if n, err := strconv.Atoi(major); err != nil || n >= 9 {
			return "", "", false
		}
	}
	return family, version, true
}

func startsWithDigit(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// source is the source package a system package was built from. Advisories of Debian, Ubuntu, Alpine and others name it (openssl), while an SBOM
// lists what is installed (libssl3).
type source struct{ name, version, release string }

// sourceOf reads the `upstream` qualifier: `openssl`, `openssl@3.0.11-1`, or, for an RPM, the file name `openssl-3.0.7-24.el9.src.rpm`.
func sourceOf(purlType string, q url.Values) source {
	up := q.Get("upstream")
	if up == "" {
		return source{}
	}
	if purlType == "rpm" {
		nvr, ok := strings.CutSuffix(up, ".src.rpm")
		if !ok {
			return source{}
		}
		i := strings.LastIndex(nvr, "-")
		if i <= 0 {
			return source{}
		}
		j := strings.LastIndex(nvr[:i], "-")
		if j <= 0 {
			return source{}
		}
		return source{name: nvr[:j], version: nvr[j+1 : i], release: nvr[i+1:]}
	}
	name, version, _ := strings.Cut(up, "@")
	return source{name: name, version: version}
}
