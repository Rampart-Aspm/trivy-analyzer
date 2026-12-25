#!/usr/bin/env bash
# Compares the analyzer with Trivy itself on real images: for each one, the SBOM another tool (Syft) writes goes through the analyzer, and
# Trivy scans the image directly with the same database. Every vulnerability Trivy finds in a package of the SBOM must come back.
#
#   docker build -t trivy-analyzer:live . && scripts/live.sh trivy-analyzer:live [name...]
#
# Names are those of scripts/live-images.txt; none means all. LIVE_VOLUME names a Docker volume to keep the database in between runs, LIVE_OUT a
# directory to keep the files in, LIVE_PARALLEL how many images are read at once (2).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
image=${1:?the image of the analyzer}; shift
syft=anchore/syft:v1.58.0
c="trivy-analyzer-live-$$"
out=${LIVE_OUT:-$(mktemp -d)}
mkdir -p "$out"
cleanup() { docker rm -f "$c" >/dev/null 2>&1 || true; [ -n "${LIVE_OUT:-}" ] || rm -rf "$out"; }
trap cleanup EXIT

# As Kubernetes runs it: no privileges, a read-only root, a volume for the database.
docker run -d --name "$c" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 2g -p 127.0.0.1::50051 \
  -v "${LIVE_VOLUME:-$c}:/var/lib/trivy" --tmpfs /tmp:uid=65532,mode=1777 "$image" >/dev/null
if [ -z "${LIVE_VOLUME:-}" ]; then trap 'cleanup; docker volume rm "$c" >/dev/null 2>&1 || true' EXIT; fi
for _ in $(seq 1 300); do docker logs "$c" 2>&1 | grep -q '"msg":"ready"' && break; sleep 2; done
docker logs "$c" 2>&1 | grep '"msg":"ready"' || { docker logs "$c" 2>&1 | tail -20; echo "the analyzer did not get ready" >&2; exit 1; }

scan() { # scan <name=image>
  local n=${1%%=*} i=${1#*=}
  # Syft unpacks the layers in /tmp, and its image has none
  mkdir -p "$out/tmp-$n"
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$out/tmp-$n:/tmp" -v "$out:/out" "$syft" -q "registry:$i" --platform linux/amd64 -o "cyclonedx-json=/out/$n.sbom.json"
  rm -rf "$out/tmp-$n"
  docker run --rm --network "container:$c" -e HOME=/tmp -e TRIVY_CACHE_DIR=/tmp/cache --entrypoint trivy "$image" image --image-src remote --platform linux/amd64 --server http://127.0.0.1:4954 \
    --scanners vuln --format json --quiet --timeout 15m "$i" >"$out/$n.trivy.json"
  echo "scanned $n ($i)"
}
export -f scan; export out syft image c

want=" $* "
grep -v '^#' "$here/scripts/live-images.txt" | while IFS= read -r l; do
  if [ "$want" = "  " ] || [[ "$want" == *" ${l%%=*} "* ]]; then echo "$l"; fi
done | xargs -P "${LIVE_PARALLEL:-2}" -I{} bash -euo pipefail -c 'scan "$1"' _ {}

cd "$here"
LIVE_ADDR=$(docker port "$c" 50051/tcp) LIVE_DIR=$out go test -tags live -run TestLive -v -count=1 . | tee "$out/result.log" | grep -vE '^=== '
if grep -h '"level":"WARN"' <(docker logs "$c" 2>&1) | grep 'did not read'; then echo "Trivy left components out" >&2; exit 1; fi
