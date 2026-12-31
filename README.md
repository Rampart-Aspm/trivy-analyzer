# Trivy analyzer for Rampart

A [Rampart](https://github.com/taha2samy-3/Rampart) **external analyzer**: a gRPC service that Rampart calls with the components of an SBOM and that answers with the
vulnerabilities [Trivy](https://github.com/aquasecurity/trivy) knows for them. Trivy runs **inside** the container and keeps its own database, so there is nothing else to
install; or the service asks a Trivy server you already run. This repository holds the service, its image, and the Helm chart that installs it and tells Rampart about it.

It speaks the contract in `api/analyzer/v1/analyzer.proto` (`Analyze`, `GetMetadata`, `HealthCheck`). It needs no account and no token, and the SBOM does not leave the
cluster: only the database is downloaded.

## Install

```sh
helm install rampart-analyzer-trivy oci://ghcr.io/rampart-aspm/charts/rampart-analyzer-trivy --version 0.1.0 -n tools --create-namespace
```

This creates a `ClusterExternalAnalyzer`, for every tenant. For one tenant, install it in that tenant's namespace (`-n acme`) with `--set analyzer.scope=namespace`. The first start downloads the
database; the pod is Ready when it is there. In Rampart, the Analyzers page lists it, and **Test** shows Trivy's version and the date of its database.

With a Trivy server that already runs, add `--set trivy.serverUrl=http://trivy.tools:4954`, and `--set trivy.tokenSecret.name=<Secret>` when it asks for a token. The
[chart's README](charts/rampart-analyzer-trivy/README.md) has the other values: a volume for the database, a private registry, a proxy, a network policy.

## How it behaves

It does nothing on its own apart from keeping the database current. Rampart decides when an SBOM is analyzed. One `Analyze` call:

1. Writes the components as CycloneDX: the libraries in one file, and the system packages in one file for each distribution, because Trivy reads one operating system from a file.
2. Runs `trivy sbom` on each file against the Trivy server (inside, or yours), and turns the reports into findings.
3. **Answers completely or not at all.** If one scan fails, if the server has no database, or if Trivy read none of the packages of a file, the call fails and returns no
   finding. Rampart closes what an analyzer no longer reports, so a partial answer would close vulnerabilities that are still there.

What cannot be looked up is counted and not guessed at. The counts are in the call's metrics and in the log:

| Metric | What it counts |
|---|---|
| `components_skipped` | No package URL, no version, or a system package that does not say which release of its distribution it is for. |
| `components_unsupported` | A type Trivy has no advisories for: GitHub Actions, OCI images, Conda and others. |
| `components_no_module` | A package of a module stream (RHEL 8 and its relatives) whose package URL does not name the stream. Its advisories depend on it. |
| `components_not_read` | Sent, and left out by Trivy. |

### What is translated for Trivy

Trivy answers nothing, without an error, when a distribution or a package is not named its way. The service takes care of these:

| In the SBOM | What Trivy needs |
|---|---|
| `distro=rhel-9.4`, `almalinux-9.3`, `ol-9`, `amzn-2023`, `mariner-2.0`, a codename such as `bookworm` | Its own names: `redhat`, `alma`, `oracle`, `amazon`, `cbl-mariner`, and a number. A distribution it has no data for (Fedora, Arch, CentOS Stream) is counted as skipped. |
| `pkg:rpm/almalinux/openssl` | A package URL with its own name for the distribution, or with none. The namespace is left out. |
| `upstream=openssl-3.0.7-24.el9.src.rpm` | The source package, which the advisories of Debian, Ubuntu, Alpine and others name. |
| `rpmmod=nodejs:16:...` or `modularitylabel=...` | The module stream of the package. |
| `pkg:golang/github.com/golang-jwt/jwt@v4.5.0#v4` | The whole path of the module, `github.com/golang-jwt/jwt/v4`. |
| `v0.0.0-20230424133805-...` for a Go module whose path ends in `/v2` or later | Nothing: it is not a version of that module but the date of a checkout, older than every fix. It is counted as skipped. |

### How a vulnerability becomes a finding

| Trivy | Finding | |
|---|---|---|
| `VulnerabilityID` | `vulnerability_id` | |
| `Severity` | `severity` | The one Trivy chose, which is the distribution's own when it gives one. |
| `CVSS` | `cvss_score`, `cvss_vector` | Of the source the severity came from, then NVD, then another. |
| `FixedVersion`, `Status` | `fixed_version`, `recommendation` | Without a fix, the recommendation says when the distribution will not fix it, has put it off, or has ended the release. |
| `Title`, `Description`, `CweIDs`, `PrimaryURL` | `title`, `description`, `cwes`, `source_advisory_url` | |
| the component | `affected_component_ref` | The `ref` the caller sent. |

## Configuration

The chart sets all of it. Without the chart, from the environment:

| Variable | Default | |
|---|---|---|
| `TRIVY_SERVER_URL` | | Empty: Trivy inside. An address: that Trivy server. |
| `TRIVY_TOKEN_FILE` | | The file with the token of that server. |
| `TRIVY_CACHE_DIR` | `/var/lib/trivy` | Where the Trivy inside keeps its database. About 2 GiB, and twice that for a moment when a new one arrives. |
| `TRIVY_DB_REPOSITORY` | Trivy's own | Where the database is downloaded from. This and every other `TRIVY_...` variable is Trivy's. |
| `ANALYZER_LISTEN` | `:50051` | |
| `ANALYZER_CONCURRENCY` | `2` | How many SBOMs are looked up at once. The others wait. |
| `ANALYZER_START_TIMEOUT` | `15m` | How long the Trivy inside may take to get its first database. After that the process ends. |
| `ANALYZER_TMP` | the system's | Where the files of one lookup are written. They are removed after it. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | | Serve gRPC over TLS. |

A mistake is refused at the start, and all of them are listed at once. The standard gRPC health service answers too: the service name `ready` says whether Trivy has a database.

To try it without Kubernetes:

```sh
docker run --rm -p 50051:50051 -v trivy-db:/var/lib/trivy ghcr.io/rampart-aspm/analyzers/trivy:0.1.0
```

## Tests

| Command | What it proves |
|---|---|
| `go test -race ./...` | The translation above, every failure, deadlines, the token, the configuration, and the contract over a real gRPC connection with a stand-in for Trivy. |
| `scripts/live.sh <image>` | **The same answers as Trivy itself.** For the 20 images of `scripts/live-images.txt`, Syft writes the SBOM, the analyzer reads it, and Trivy scans the image directly. It fails when one vulnerability of a listed package is missing. |
| `scripts/kind.sh` | The chart in a cluster: Trivy inside with a volume, a pod that starts again without a download, a Trivy server with a token, and a wrong token. It runs only on kind. |
| `scripts/check-chart.sh` | What the chart renders is what Rampart's CRDs accept, and what cannot work is refused. |
| `scripts/check-trivy.sh` | The Trivy image this one is built on is signed by Trivy's release workflow. |
| `scripts/check-contract.sh` | The copy of the contract is Rampart's. |

CI runs all of them on every change, and once a week, because the data changes without this repository changing.

## Limits

- **It finds what the SBOM lists.** A package the SBOM leaves out, or lists without a version, is not looked up. One it lists with another version is looked up as that
  version: Syft reads `11.2.0` from `mssql-jdbc-11.2.0.jre11.jar`, and one vulnerability of Keycloak's image is missed for it.
- **It can find more than a scan of the image.** Trivy leaves out the libraries a distribution's own package brought (the modules inside RHEL's `npm`), because the distribution fixes
  them itself. An SBOM does not say who brought a library, so those are reported.
- **A Go program built from a checkout** whose module path has no `/v2` ending cannot be told from a module that never had a release, so old vulnerabilities of its own module may be reported.
- **Module streams.** Syft writes the stream of a package in a property and not in the package URL, which is all Rampart sends. Those packages (`nodejs`, `php`, `postgresql` and
  others installed from a module on RHEL 8) are counted in `components_no_module` and not looked up. An SBOM made by Trivy names the stream in the package URL.
- **Secrets, misconfiguration and licences** are Trivy's too, but they need the files and not an SBOM. Rampart reads those from Trivy's own report.
- **TLS** works with a certificate of a public authority only: Rampart has no setting for a private one.
- **Not yet run end to end** with a running Rampart in a cluster. Each side is tested against the contract.

## The contract

`api/analyzer/v1/` is a copy of Rampart's analyzer contract (`pkg/api/analyzer/v1/analyzer.proto`, which Rampart owns) and of the Go code generated from it. Only the
`go_package` line names this module. When Rampart changes the contract, copy the `.proto` again and regenerate the Go code with `protoc`.

## Releasing

| Tag | Publishes |
|---|---|
| `vX.Y.Z` | The image `ghcr.io/rampart-aspm/analyzers/trivy:X.Y.Z`, for amd64 and arm64, signed and with provenance. |
| `chart-vX.Y.Z` | The chart to `oci://ghcr.io/rampart-aspm/charts`, signed, with a GitHub release. `Chart.yaml` and the chart's `CHANGELOG.md` must have the same version. |

The chart installs the image tagged with its `appVersion`, so the image is released first. To move to a newer Trivy, change the version and the digest in the `Dockerfile`.
