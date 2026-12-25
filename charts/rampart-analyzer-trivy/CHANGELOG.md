# Changelog

## [0.1.0]

First release. A Rampart external analyzer (gRPC) that looks up the components of an SBOM with Trivy 0.77.0, and the `ClusterExternalAnalyzer` (`analyzer.scope: cluster`, the default) or `ExternalAnalyzer` (`analyzer.scope: namespace`) that tells Rampart about it. Trivy runs inside the pod and keeps its own database, on an `emptyDir` or on a volume; or `trivy.serverUrl` names a Trivy server that already runs, with its token read from a mounted Secret.
