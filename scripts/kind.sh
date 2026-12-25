#!/usr/bin/env bash
# Installs the chart on a throwaway kind cluster, both ways: Trivy inside with its database on a volume, then a Trivy server elsewhere with a
# token. IMAGE is a tag of the image that kind was given (kind load docker-image). It runs in CI.
#
# It refuses to run unless the current kubectl context is a local kind cluster.
set -euo pipefail
: "${IMAGE:?the image, as repository:tag}"
here=$(cd "$(dirname "$0")/.." && pwd)
chart="$here/charts/rampart-analyzer-trivy"
ctx=$(kubectl config current-context)
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
case "$ctx" in kind-*) ;; *) echo "refusing to run on context '$ctx': this test only runs on a kind cluster" >&2; exit 2 ;; esac
case "$server" in https://127.0.0.1:*|https://localhost:*) ;; *) echo "refusing to run against '$server': not a local API server" >&2; exit 2 ;; esac

forward=
trap '[ -z "$forward" ] || kill "$forward" 2>/dev/null || true' EXIT
diagnostics() {
  local d
  kubectl -n tools get all,pvc,events 2>&1 | tail -50
  for d in inside outside trivy; do kubectl -n tools logs "deploy/$d" --tail=40 2>&1 | cut -c1-400; done
}
trap diagnostics ERR
smoke() { # smoke <deployment>: call it as Rampart does, through its Service
  local rc=0
  kubectl -n tools port-forward "svc/$1" 50551:50051 >/dev/null & forward=$!
  for _ in $(seq 1 30); do (exec 3<>/dev/tcp/127.0.0.1/50551) 2>/dev/null && break; sleep 1; done
  (cd "$here" && LIVE_ADDR=127.0.0.1:50551 go test -tags live -run TestSmoke -v -count=1 .) || rc=$?
  kill "$forward"; wait "$forward" 2>/dev/null || true; forward=
  return "$rc"
}
common=(--namespace tools --set "image.repository=${IMAGE%:*}" --set "image.tag=${IMAGE##*:}" --set image.pullPolicy=Never)

kubectl create namespace tools
kubectl apply --server-side -f "$here/testdata/crds"
kubectl wait --for=condition=Established crd/clusterexternalanalyzers.rampart.aspm.dev crd/externalanalyzers.rampart.aspm.dev --timeout=60s

echo "=== Trivy inside, its database on a volume"
helm install inside "$chart" "${common[@]}" --set fullnameOverride=inside --set trivy.database.persistence.enabled=true --wait --timeout 10m
smoke inside
kubectl get clusterexternalanalyzer inside -o jsonpath='{.spec}{"\n"}'

echo "=== The next pod finds the database on the volume"
kubectl -n tools rollout restart deploy/inside
kubectl -n tools rollout status deploy/inside --timeout=5m
if kubectl -n tools logs deploy/inside | grep -q 'Downloading vulnerability DB'; then echo "the database was downloaded again" >&2; false; fi
smoke inside

echo "=== A Trivy server elsewhere, with a token"
kubectl create namespace acme
kubectl -n tools create secret generic trivy-token --from-literal=token=for-this-test
kubectl -n tools apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: trivy}
spec:
  selector: {matchLabels: {app: trivy}}
  template:
    metadata: {labels: {app: trivy}}
    spec:
      containers:
        - name: trivy
          image: $IMAGE
          imagePullPolicy: Never
          command: [trivy, server, --listen, "0.0.0.0:4954", --token, for-this-test, --cache-dir, /var/lib/trivy]
          readinessProbe: {httpGet: {path: /healthz, port: 4954}}
          volumeMounts: [{name: db, mountPath: /var/lib/trivy}]
      volumes: [{name: db, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: trivy}
spec: {selector: {app: trivy}, ports: [{port: 4954}]}
YAML
kubectl -n tools rollout status deploy/trivy --timeout=10m
helm install outside "$chart" "${common[@]}" --set fullnameOverride=outside --set trivy.serverUrl=http://trivy.tools:4954 --set trivy.tokenSecret.name=trivy-token \
  --set analyzer.scope=namespace --set analyzer.namespace=acme --wait --timeout 5m
smoke outside
kubectl -n acme get externalanalyzer outside -o jsonpath='{.spec}{"\n"}'

echo "=== A wrong token is an error, never an empty answer"
kubectl -n tools create secret generic wrong-token --from-literal=token=another
helm upgrade outside "$chart" "${common[@]}" --set fullnameOverride=outside --set trivy.serverUrl=http://trivy.tools:4954 --set trivy.tokenSecret.name=wrong-token \
  --set analyzer.scope=namespace --set analyzer.namespace=acme --wait --timeout 5m
answer=$(smoke outside 2>&1) && { echo "a wrong token was accepted: $answer" >&2; false; }
grep 'code = Unavailable' <<<"$answer" | cut -c1-300
echo "OK"
