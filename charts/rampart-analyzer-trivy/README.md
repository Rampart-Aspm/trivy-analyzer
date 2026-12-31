# rampart-analyzer-trivy

Installs the [Trivy analyzer](https://github.com/Rampart-Aspm/trivy-analyzer) for Rampart: a Deployment and a Service, and the resource that tells Rampart
about it, a `ClusterExternalAnalyzer` (for every tenant) or an `ExternalAnalyzer` (for one tenant's namespace). Rampart must be installed first: the chart needs its CRDs.

```sh
helm install rampart-analyzer-trivy oci://ghcr.io/rampart-aspm/charts/rampart-analyzer-trivy --version 0.1.0 -n tools --create-namespace
```

Nothing else is needed: Trivy runs inside the pod and downloads its vulnerability database at the first start. The pod is Ready when the database is there.

With a Trivy server that already runs, the pod holds no database:

```sh
kubectl -n tools create secret generic trivy-token --from-literal=token=<the server's token>   # only when it asks for one
helm install rampart-analyzer-trivy oci://ghcr.io/rampart-aspm/charts/rampart-analyzer-trivy --version 0.1.0 -n tools \
  --set trivy.serverUrl=http://trivy.tools:4954 --set trivy.tokenSecret.name=trivy-token
```

`values.yaml` says what each value does. The ones that matter:

| Value | Default | |
|---|---|---|
| `trivy.serverUrl` | `""` | Empty: Trivy inside. An address: a Trivy server, which should run Trivy 0.77 too. |
| `trivy.tokenSecret.name`, `.key` | `""`, `token` | The Secret with that server's token. It never goes through values. |
| `trivy.database.persistence.enabled` | `false` | `true` keeps the database on a volume (`size`, `storageClass`, or an `existingClaim`), so that a new pod does not download it again. For one replica. |
| `trivy.database.repositories` | `[]` | Where the database is downloaded from. Empty is Trivy's own list. Name your registry in a cluster without the internet. |
| `trivy.concurrency` | `2` | How many SBOMs are looked up at once in one pod. |
| `analyzer.scope` | `cluster` | `cluster` creates a `ClusterExternalAnalyzer`; `namespace` creates an `ExternalAnalyzer` for one tenant: install the chart in that tenant's namespace, because Rampart lets it name only a Service there. |
| `analyzer.timeoutSeconds` | `300` | How long Rampart waits for one SBOM. |
| `extraEnv` | `[]` | A proxy, or a setting of Trivy. |
| `networkPolicy.enabled` | `false` | With it on, `networkPolicy.ingressFrom` (who may call the analyzer) is required. |
| `tls.secretName` | `""` | Serve gRPC over TLS. Rampart accepts only a certificate of a public authority. |

The node needs room for the database: about 2 GiB while it is used and twice that for a moment when a new one arrives (`trivy.database.sizeLimit`, 6 GiB).

The chart refuses a configuration that cannot work when it is rendered: scope `namespace` without a namespace, an unknown scope, a timeout over Rampart's limit of 600
seconds, a server address that is not `http` or `https` or that holds a password, a token without a server, one volume for two pods, a network policy with nobody allowed to call.
