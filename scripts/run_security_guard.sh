#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET="${1:-${REPO_ROOT}/templates/sample-risky-changes.diff}"
POLICY="${2:-${REPO_ROOT}/templates/guard-policy.json}"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

echo "[1/2] Running zero-token secret, PII & OWASP scanner..."
"${PYTHON_BIN}" "${SCRIPT_DIR}/secret_pii_scanner.py" \
  --input "${TARGET}" \
  --policy "${POLICY}"

if command -v node >/dev/null 2>&1; then
  echo "[2/2] Generating <350-token AI PR Review Brief..."
  node "${SCRIPT_DIR}/pr_brief_compactor.ts" --input "${TARGET}"
else
  echo "[2/2] Skipping PR brief compactor (node not found)."
fi
