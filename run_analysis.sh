#!/usr/bin/env bash
# run_analysis.sh
#
# Runs two Ghidra headless analyses of the same binary using analyzeHeadless
# (Ghidra's built-in launcher).  Ghidra 11+ runs .py scripts natively via
# its embedded Python engine without needing JPype/pyghidraRun.
#
#   Run 1 – BASELINE   : no dedup scripts  (shows duplicate label-functions)
#   Run 2 – DEDUP      : PreDeduplicateLabels.py + PostDeduplicateLabels.py
#
# Usage:
#   chmod +x run_analysis.sh && ./run_analysis.sh

set -euo pipefail

# Force JDK 21 – JDK 24 has a SIGBUS crash in CodeHeap::allocate on macOS arm64
export JAVA_HOME="/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GHIDRA_INSTALL="/opt/homebrew/Cellar/ghidra/12.1/libexec"
HEADLESS="${GHIDRA_INSTALL}/support/analyzeHeadless"
BINARY="${SCRIPT_DIR}/bin/vuln_with_labels"
GHIDRA_SCRIPTS="${SCRIPT_DIR}/ghidra_scripts"
PROJECTS_DIR="${SCRIPT_DIR}/ghidra_projects"
RESULTS_DIR="${SCRIPT_DIR}/results"

NORMAL_PROJECT="${PROJECTS_DIR}/normal"
DEDUP_PROJECT="${PROJECTS_DIR}/dedup"
NORMAL_RESULT="${RESULTS_DIR}/normal_functions.txt"
DEDUP_RESULT="${RESULTS_DIR}/dedup_functions.txt"

# ---------------------------------------------------------------------------
# Sanity checks
# ---------------------------------------------------------------------------
if [[ ! -f "${BINARY}" ]]; then
    echo "[ERROR] Binary not found: ${BINARY}"
    exit 1
fi
if [[ ! -x "${HEADLESS}" ]]; then
    echo "[ERROR] analyzeHeadless not found: ${HEADLESS}"
    exit 1
fi

mkdir -p "${NORMAL_PROJECT}" "${DEDUP_PROJECT}" "${RESULTS_DIR}"

# ---------------------------------------------------------------------------
# Run 1: BASELINE (no dedup scripts)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================="
echo "  RUN 1 – BASELINE (no dedup scripts)"
echo "======================================================================="

"${HEADLESS}" \
    "${NORMAL_PROJECT}" vuln_normal \
    -import "${BINARY}" \
    -scriptPath "${GHIDRA_SCRIPTS}" \
    -postScript ExportFunctionList.java "${NORMAL_RESULT}" \
    -deleteProject \
    2>&1 | tee "${RESULTS_DIR}/normal_ghidra.log"

echo ""
echo "[RUN 1] Function list written to: ${NORMAL_RESULT}"

# ---------------------------------------------------------------------------
# Run 2: DEDUP (Pre + Post deduplication scripts)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================="
echo "  RUN 2 – DEDUP (PreDeduplicateLabels + PostDeduplicateLabels)"
echo "======================================================================="

"${HEADLESS}" \
    "${DEDUP_PROJECT}" vuln_dedup \
    -import "${BINARY}" \
    -scriptPath "${GHIDRA_SCRIPTS}" \
    -preScript  PreDeduplicateLabels.java \
    -postScript PostDeduplicateLabels.java \
    -postScript ExportFunctionList.java "${DEDUP_RESULT}" \
    -deleteProject \
    2>&1 | tee "${RESULTS_DIR}/dedup_ghidra.log"

echo ""
echo "[RUN 2] Function list written to: ${DEDUP_RESULT}"

# ---------------------------------------------------------------------------
# Quick terminal diff
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================="
echo "  QUICK DIFF (baseline vs dedup)"
echo "======================================================================="
echo "--- baseline: ${NORMAL_RESULT}"
echo "+++ dedup:    ${DEDUP_RESULT}"
echo ""
diff "${NORMAL_RESULT}" "${DEDUP_RESULT}" || true

# ---------------------------------------------------------------------------
# Detailed report
# ---------------------------------------------------------------------------
echo ""
if python3 "${SCRIPT_DIR}/compare_results.py" 2>/dev/null; then
    :
else
    echo "Run  python3 compare_results.py  for a detailed report."
fi