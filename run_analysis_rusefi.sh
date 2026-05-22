#!/usr/bin/env bash
# run_analysis_rusefi.sh
#
# Runs two Ghidra headless analyses of bin/rusefi.bin (raw STM32 ARM firmware,
# no ELF/PE headers).  Because the file has no headers we must supply:
#
#   -processor  ARM:LE:32:v7   – ARMv7-M (Cortex-M4), little-endian 32-bit
#   -cspec      default        – standard ARM calling convention
#   -loader     BinaryLoader   – treat the file as a raw flat binary
#   -loader-baseaddr 0x08000000 – STM32 internal flash start address
#
#   Run 1 – BASELINE   : no dedup scripts  (shows duplicate label-functions)
#   Run 2 – DEDUP      : PreDeduplicateLabels.java + PostDeduplicateLabels.java
#
# Usage:
#   chmod +x run_analysis_rusefi.sh && ./run_analysis_rusefi.sh

set -euo pipefail

# Force JDK 21 – JDK 24 has a SIGBUS crash in CodeHeap::allocate on macOS arm64
export JAVA_HOME="/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GHIDRA_INSTALL="/opt/homebrew/Cellar/ghidra/12.1/libexec"
HEADLESS="${GHIDRA_INSTALL}/support/analyzeHeadless"
BINARY="${SCRIPT_DIR}/bin/rusefi.bin"
GHIDRA_SCRIPTS="${SCRIPT_DIR}/ghidra_scripts"
PROJECTS_DIR="${SCRIPT_DIR}/ghidra_projects"
RESULTS_DIR="${SCRIPT_DIR}/results"

NORMAL_PROJECT="${PROJECTS_DIR}/rusefi_normal"
DEDUP_PROJECT="${PROJECTS_DIR}/rusefi_dedup"
NORMAL_RESULT="${RESULTS_DIR}/rusefi_normal_functions.txt"
DEDUP_RESULT="${RESULTS_DIR}/rusefi_dedup_functions.txt"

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
# Shared import options for a raw ARM firmware blob
# ---------------------------------------------------------------------------
IMPORT_OPTS=(
    -processor   "ARM:LE:32:v7"
    -cspec       "default"
    -loader      "BinaryLoader"
    -loader-baseaddr "0x08000000"
    -overwrite
)

# ---------------------------------------------------------------------------
# Run 1: BASELINE (no dedup scripts)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================="
echo "  RUN 1 – BASELINE (no dedup scripts)  [rusefi.bin]"
echo "======================================================================="

"${HEADLESS}" \
    "${NORMAL_PROJECT}" rusefi_normal \
    -import "${BINARY}" \
    "${IMPORT_OPTS[@]}" \
    -scriptPath "${GHIDRA_SCRIPTS}" \
    -postScript ExportFunctionList.java "${NORMAL_RESULT}" \
    -deleteProject \
    2>&1 | tee "${RESULTS_DIR}/rusefi_normal_ghidra.log"

echo ""
echo "[RUN 1] Function list written to: ${NORMAL_RESULT}"
echo "[RUN 1] Total functions found: $(grep -c '|' "${NORMAL_RESULT}" 2>/dev/null || echo 0)"

# ---------------------------------------------------------------------------
# Run 2: DEDUP (Pre + Post deduplication scripts)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================="
echo "  RUN 2 – DEDUP (PreDeduplicateLabels + PostDeduplicateLabels)  [rusefi.bin]"
echo "======================================================================="

"${HEADLESS}" \
    "${DEDUP_PROJECT}" rusefi_dedup \
    -import "${BINARY}" \
    "${IMPORT_OPTS[@]}" \
    -scriptPath "${GHIDRA_SCRIPTS}" \
    -preScript  PreDeduplicateLabels.java \
    -postScript PostDeduplicateLabels.java \
    -postScript ExportFunctionList.java "${DEDUP_RESULT}" \
    -deleteProject \
    2>&1 | tee "${RESULTS_DIR}/rusefi_dedup_ghidra.log"

echo ""
echo "[RUN 2] Function list written to: ${DEDUP_RESULT}"
echo "[RUN 2] Total functions found: $(grep -c '|' "${DEDUP_RESULT}" 2>/dev/null || echo 0)"

# ---------------------------------------------------------------------------
# Quick terminal diff
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================="
echo "  QUICK DIFF (baseline vs dedup)  [rusefi.bin]"
echo "======================================================================="
echo "--- baseline : ${NORMAL_RESULT}"
echo "+++ dedup    : ${DEDUP_RESULT}"
echo ""
diff "${NORMAL_RESULT}" "${DEDUP_RESULT}" || true

# ---------------------------------------------------------------------------
# Detailed report (no expected-labels or must-survive constraints because
# rusefi.bin is a real firmware blob — we report all differences neutrally)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================="
echo "  DETAILED REPORT"
echo "======================================================================="
python3 "${SCRIPT_DIR}/compare_results.py" \
    --normal "${NORMAL_RESULT}" \
    --dedup  "${DEDUP_RESULT}" \
    --expected-labels \
    --must-survive \
    || true

echo ""
echo "Full logs:"
echo "  ${RESULTS_DIR}/rusefi_normal_ghidra.log"
echo "  ${RESULTS_DIR}/rusefi_dedup_ghidra.log"