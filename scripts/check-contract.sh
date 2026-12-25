#!/usr/bin/env bash
# api/analyzer/v1 is a copy of Rampart's analyzer contract (pkg/api/analyzer/v1/analyzer.proto in the Rampart repository, which owns it).
# This fails when the copy differs from Rampart's, apart from the go_package line. RAMPART_REF picks the branch or tag (default main).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
ref=${RAMPART_REF:-main}
url="https://raw.githubusercontent.com/taha2samy-3/Rampart/${ref}/pkg/api/analyzer/v1/analyzer.proto"
norm() { sed 's#^option go_package = .*#option go_package = "-";#'; }
diff <(curl -fsSL "$url" | norm) <(norm < "$here/api/analyzer/v1/analyzer.proto") \
  || { echo "the vendored contract differs from $url" >&2; exit 1; }
echo "the vendored contract is Rampart's ($ref)"
