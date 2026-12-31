#!/usr/bin/env bash
# Tests the chart: it lints, each shape renders resources with a spec the CRD accepts (a key the CRD does not define is dropped by the API
# server without a word, so one is a failure here), the database has a volume, a token reaches the pod as a file and never as a value, and a
# configuration that cannot work is refused when the chart is rendered, not when the pod fails.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
crds="$here/testdata/crds"   # copies of the two CRDs of Rampart (deploy/crds): refresh them when Rampart changes them
chart="$here/charts/rampart-analyzer-trivy"
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT

for shape in cluster namespace volume; do
  helm lint --strict "$chart" -f "$chart/ci/$shape-values.yaml" >/dev/null
  helm template r "$chart" -n "$([ "$shape" = namespace ] && echo acme || echo tools)" -f "$chart/ci/$shape-values.yaml" > "$out/$shape.yaml"
done
helm template r "$chart" -n tools --set trivy.serverUrl=https://trivy.example.com --set networkPolicy.enabled=true \
  --set 'networkPolicy.ingressFrom[0].podSelector.matchLabels.a=b' > "$out/https.yaml"
helm template r "$chart" -n tools --set trivy.database.persistence.enabled=true --set trivy.database.persistence.existingClaim=mine > "$out/claim.yaml"

python3 -I - "$out" "$crds" <<'PY'
import sys, os, yaml
out, crds = sys.argv[1:3]
def docs(f): return [d for d in yaml.safe_load_all(open(os.path.join(out, f + '.yaml'))) if d]
def one(ds, kind): return next(d for d in ds if d['kind'] == kind)
def pod(ds): return one(ds, 'Deployment')['spec']['template']['spec']
def env(ds): return {e['name']: e.get('value') for e in pod(ds)['containers'][0]['env']}
def volumes(ds): return {v['name']: v for v in pod(ds)['volumes']}
def crd_spec(name):
    d = yaml.safe_load(open(os.path.join(crds, name)))
    return d['spec']['versions'][0]['schema']['openAPIV3Schema']['properties']['spec']
types = {'string': str, 'integer': int, 'boolean': bool, 'object': dict, 'array': list}
def check(v, schema, path):
    t = schema.get('type')
    if t and not (isinstance(v, types[t]) and not (t == 'integer' and isinstance(v, bool))):
        raise AssertionError(f'{path}: {v!r} is not {t}')
    if 'enum' in schema: assert v in schema['enum'], f'{path}: {v!r} is not one of {schema["enum"]}'
    if t == 'object':
        props = schema.get('properties', {})
        for k in v: assert k in props, f'{path}.{k} is not in the CRD: the API server would drop it'
        for k, s in props.items():
            if k in v: check(v[k], s, f'{path}.{k}')
cluster, ns, vol = docs('cluster'), docs('namespace'), docs('volume')
kinds = lambda ds: sorted(d['kind'] for d in ds)
assert kinds(cluster) == ['ClusterExternalAnalyzer', 'Deployment', 'Service'], kinds(cluster)
assert kinds(ns) == ['Deployment', 'ExternalAnalyzer', 'NetworkPolicy', 'Service'], kinds(ns)
assert kinds(vol) == ['ClusterExternalAnalyzer', 'Deployment', 'NetworkPolicy', 'PersistentVolumeClaim', 'Service'], kinds(vol)

# the resource
ca, na = one(cluster, 'ClusterExternalAnalyzer'), one(ns, 'ExternalAnalyzer')
assert 'namespace' not in ca['metadata'], 'a cluster resource has no namespace'
assert na['metadata']['namespace'] == 'acme' and na['metadata']['name'] == 'trivy'
check(ca['spec'], crd_spec('clusterexternalanalyzer.yaml'), 'ClusterExternalAnalyzer.spec')
check(na['spec'], crd_spec('externalanalyzer.yaml'), 'ExternalAnalyzer.spec')
for ds, a in ((cluster, ca), (ns, na)):
    s = a['spec']
    assert s['protocol'] == 'grpc' and s['service']['namespace'] == ('tools' if a is ca else 'acme') and s['service']['port'] == 50051 and s['enabled'] is True and s['timeoutSeconds'] == 300
    assert s['service']['name'] == one(ds, 'Service')['metadata']['name'], 'the resource must name the Service the chart creates'
assert 'tls' not in ca['spec'] and na['spec']['tls'] == {'insecure': False}, 'Rampart must be told to use TLS when the service does'

# every shape: no privileges, nothing for Trivy to misread
for name in ('cluster', 'namespace', 'volume', 'https', 'claim'):
    p = pod(docs(name)); c = p['containers'][0]
    assert p['automountServiceAccountToken'] is False and p['enableServiceLinks'] is False and p['securityContext']['runAsNonRoot'] is True, name
    assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL']}}, name
    mounts, vols = {m['name'] for m in c['volumeMounts']}, {v['name'] for v in p['volumes']}
    assert mounts == vols and 'tmp' in vols, f'{name}: {mounts} {vols}'
    assert not any('TOKEN' in k and k != 'TRIVY_TOKEN_FILE' for k in env(docs(name))), 'a token must not be an environment variable'

# Trivy inside
e, v = env(cluster), volumes(cluster)
assert not {'TRIVY_SERVER_URL', 'TRIVY_TOKEN_FILE', 'TRIVY_DB_REPOSITORY'} & set(e) and e['ANALYZER_START_TIMEOUT'] == '15m'
assert v['database']['emptyDir'] == {'sizeLimit': '6Gi'} and 'strategy' not in one(cluster, 'Deployment')['spec']
c = pod(cluster)['containers'][0]
assert c['readinessProbe']['grpc'] == {'port': 50051, 'service': 'ready'} and c['livenessProbe']['grpc'] == {'port': 50051}
e, v = env(vol), volumes(vol)
assert e['TRIVY_DB_REPOSITORY'] == 'registry.example.com/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2' and e['HTTPS_PROXY'] == 'http://proxy.example.com:3128'
pvc = one(vol, 'PersistentVolumeClaim')
assert v['database']['persistentVolumeClaim']['claimName'] == pvc['metadata']['name'] and pvc['spec']['storageClassName'] == 'fast' and pvc['spec']['resources']['requests']['storage'] == '8Gi'
assert one(vol, 'Deployment')['spec']['strategy'] == {'type': 'Recreate'}
claim = docs('claim')
assert volumes(claim)['database']['persistentVolumeClaim']['claimName'] == 'mine' and 'PersistentVolumeClaim' not in kinds(claim)

# a Trivy server elsewhere
e, v = env(ns), volumes(ns)
assert e['TRIVY_SERVER_URL'] == 'http://trivy.tools:4954' and e['TRIVY_TOKEN_FILE'] == '/var/run/secrets/trivy/token' and e['TLS_CERT_FILE'].endswith('tls.crt') and 'ANALYZER_START_TIMEOUT' not in e
assert v['token']['secret'] == {'secretName': 'trivy-token', 'items': [{'key': 'token', 'path': 'token'}]} and 'database' not in v
assert 'tcpSocket' in pod(ns)['containers'][0]['readinessProbe'], 'the kubelet has no gRPC probe over TLS'

# who may be reached
port = lambda ds: one(ds, 'NetworkPolicy')['spec']['egress'][1]['ports'][0]['port']
assert (port(vol), port(ns), port(docs('https'))) == (443, 4954, 443), (port(vol), port(ns), port(docs('https')))
print('chart ok: five shapes render what the CRDs and Kubernetes accept; a token is a mounted file')
PY

n=0
refuse() { # refuse <why> <args...>: rendering must fail
  local why=$1; shift
  if helm template r "$chart" "$@" >/dev/null 2>&1; then echo "chart accepted: $why" >&2; exit 1; fi
  n=$((n+1))
}
refuse "a tenant's analyzer elsewhere"      -n tools --set analyzer.scope=namespace --set analyzer.namespace=acme
refuse "an unknown scope"                    --set analyzer.scope=tenant
refuse "a timeout over Rampart's limit"      --set analyzer.timeoutSeconds=900
refuse "a server that is not http"           --set trivy.serverUrl=trivy:4954
refuse "a password in the address"           --set trivy.serverUrl=http://a:b@trivy:4954
refuse "a token with no server"              --set trivy.tokenSecret.name=s
refuse "one volume for two pods"             --set trivy.database.persistence.enabled=true --set replicaCount=2
refuse "a misspelled key"                    --set trivy.serverURL=http://trivy:4954
refuse "no lookups at all"                   --set trivy.concurrency=0
refuse "a network policy with no callers"    --set networkPolicy.enabled=true
echo "chart refuses what cannot work ($n cases)"
