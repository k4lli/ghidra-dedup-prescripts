# Ghidra Label-Dedup — Eliminating Duplicate Scanner Findings Caused by Interior Labels

## The Problem

When a binary contains **exported assembly labels inside a function body**, Ghidra's
auto-analysis creates a separate `Function` object at each label address.  
A vulnerability scanner that consumes Ghidra's output will then report the **same
weakness once for every label**, producing duplicate findings that clutter triage.

### Example

The source file `src/vuln_with_labels.c` defines one real function —
`process_input` — which contains a classic **stack-based buffer overflow**
(`strcpy` into a fixed 64-byte buffer, CWE-121 / CWE-120).  
Four global labels are placed inside it using inline assembly:

```c
void process_input(const char *user_input) {
    char local_buf[64];                     // fixed-size, no bounds check

    __asm__ volatile (".globl validate_start\nvalidate_start:\nnop\n");
    if (user_input == NULL) { ... return; }

    __asm__ volatile (".globl empty_check\nempty_check:\nnop\n");
    if (user_input[0] == '\0') { ... return; }

    __asm__ volatile (".globl output_start\noutput_start:\nnop\n");
    strcpy(local_buf, user_input);          // ← CWE-121 here

    __asm__ volatile (".globl cleanup_label\ncleanup_label:\nnop\n");
    printf("processed: %s\n", local_buf);
}
```

---

## Expected Scanner Output — WITHOUT the fix

Ghidra creates **5 separate Function objects** from one real function.
A scanner reports the `strcpy` overflow in every one of them:

| "Function" name | Address | Reality | Findings reported |
|---|---|---|---|
| `_process_input` | `0x1000004b8` | ✅ real function | CWE-121, CWE-120 |
| `validate_start` | `0x1000004c8` | ⚠️ interior label | CWE-121, CWE-120 ← **duplicate** |
| `empty_check` | `0x1000004e8` | ⚠️ interior label | CWE-121, CWE-120 ← **duplicate** |
| `output_start` | `0x10000050c` | ⚠️ interior label | CWE-121, CWE-120 ← **duplicate** |
| `cleanup_label` | `0x100000528` | ⚠️ interior label | CWE-121, CWE-120 ← **duplicate** |

**Result: 1 real vulnerability reported 5 times under 5 different names.**

---

## Expected Scanner Output — WITH the fix

After the dedup scripts run, only the real function survives:

| Function name | Address | Findings reported |
|---|---|---|
| `_process_input` | `0x1000004b8` | CWE-121, CWE-120 |

**Result: 1 real vulnerability reported exactly once.**  
Reduction: **5 → 1** (4 duplicate findings eliminated).

---

## How the Fix Works

Two Ghidra headless scripts are injected around auto-analysis:

### `PreDeduplicateLabels.java` (pre-analysis)

Runs **before** Ghidra's auto-analysis.  
Snapshots every symbol that is a plain label (not yet a Function) into a
program property, so the post-script knows which addresses were bare labels
before analysis promoted them.

### `PostDeduplicateLabels.java` (post-analysis)

Runs **after** Ghidra's auto-analysis.  
Detects spurious label-functions using two conditions:

1. **Address-adjacent** — the function's entry byte immediately follows the
   last byte of the preceding function (zero gap).  
   A genuine separately-compiled function will have at least a small gap or
   will not be placed strictly consecutively.

2. **No incoming CALL references** — the function is never the target of a
   `BL`/`CALL` instruction.  A real function is always called somewhere.

Any function matching both criteria (and not named after a well-known OS
entry point such as `entry`, `main`, `_start`) is removed.  
If a stray CALL cross-reference somehow points at the removed address, it is
re-targeted to the nearest surviving predecessor before deletion.

---

## Repository Layout

```
bin/
  vuln_with_labels        ← AArch64 Mach-O binary (feed this to your scanner)

src/
  vuln_with_labels.c      ← C source with interior labels + CWE-121 vulnerability

ghidra_scripts/
  PreDeduplicateLabels.java   ← snapshot labels before analysis
  PostDeduplicateLabels.java  ← remove spurious label-functions after analysis
  ExportFunctionList.java     ← export function table to a text file

run_analysis.sh           ← runs both Ghidra passes (baseline + dedup)
compare_results.py        ← validates the diff and prints a PASS/FAIL report

results/
  normal_functions.txt    ← baseline function list (16 entries, 4 spurious)
  dedup_functions.txt     ← dedup function list   (12 entries, 0 spurious)

venv/                     ← Python 3 venv (needed by compare_results.py)
```

---

## How to Run

```bash
# 1. Run both Ghidra passes and print the comparison
bash run_analysis.sh

# 2. Inspect the validated report
source venv/bin/activate
python3 compare_results.py
```

Expected final output:

```
── VERDICT ──
  PASS ✓
  • 4 spurious label-function(s) removed
  • All required functions preserved
```

---

## Integrating into Your Scanner Pipeline

Pass the two scripts to `analyzeHeadless` via `-preScript` / `-postScript`:

```bash
analyzeHeadless <project_dir> <project_name> \
  -import <binary> \
  -scriptPath /path/to/ghidra_scripts \
  -preScript  PreDeduplicateLabels.java \
  -postScript PostDeduplicateLabels.java \
  -postScript <your_existing_export_script>
```

No changes to your existing export or scanning scripts are required.
The dedup scripts are self-contained and add roughly 1–2 seconds per binary.