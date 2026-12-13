#!/usr/bin/env bash
set -euo pipefail

mkdir -p reports
labscan \
  --target 127.0.0.1 \
  --ports 22,80,443,8080,8443 \
  --timeout 0.5 \
  --workers 100 \
  --output reports/local-lab.json
