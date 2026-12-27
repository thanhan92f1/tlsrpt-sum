#!/bin/sh
# Build a single-file zipapp: python3 tlsrpt-sum.pyz [options] PATH...
# The package has no runtime dependencies, so the archive is self-contained.
set -eu
out=${1:-dist/tlsrpt-sum.pyz}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp -R src/tlsrpt_sum "$stage/"
find "$stage" -name '__pycache__' -prune -exec rm -rf {} +
cat > "$stage/__main__.py" <<'PY'
import sys

from tlsrpt_sum.cli import main

sys.exit(main())
PY
mkdir -p "$(dirname "$out")"
python -m zipapp "$stage" -p "/usr/bin/env python3" -o "$out"
echo "built $out"
