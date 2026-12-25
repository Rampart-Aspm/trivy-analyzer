#!/usr/bin/env bash
# The Dockerfile builds on Trivy's own image, by digest. This checks that the digest is the one its version tag has today, and that Trivy's
# release workflow signed it. Needs cosign and docker.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
ref=$(sed -nE 's/^FROM (ghcr\.io\/aquasecurity\/trivy:[0-9.]+@sha256:[a-f0-9]{64})$/\1/p' "$here/Dockerfile")
[ -n "$ref" ] || { echo "the Dockerfile has no 'FROM ghcr.io/aquasecurity/trivy:<version>@<digest>'" >&2; exit 1; }
tag=${ref%@*}; digest=${ref#*@}; version=${tag##*:}
now=$(docker buildx imagetools inspect "$tag" --format "{{.Manifest.Digest}}")
[ "$now" = "$digest" ] || { echo "$tag is $now, the Dockerfile has $digest" >&2; exit 1; }
cosign verify "ghcr.io/aquasecurity/trivy@$digest" \
  --certificate-identity-regexp "^https://github\.com/aquasecurity/trivy/\.github/workflows/[a-z-]+\.yaml@refs/tags/v${version//./\\.}$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
echo "$ref is signed by Trivy's release workflow"
