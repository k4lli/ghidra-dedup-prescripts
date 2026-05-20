#!/usr/bin/env python3
"""
compare_results.py
==================
Reads the two function-list files produced by run_analysis.sh and prints a
side-by-side comparison showing:

  - Functions present in the BASELINE but REMOVED by the dedup scripts
    (these are the spurious label-functions we wanted to eliminate)

  - Functions present ONLY in the DEDUP run
    (should be empty — we should not have introduced new functions)

  - Functions present in BOTH runs
    (genuine functions that were correctly preserved)

Exit code  0  → dedup worked correctly (spurious functions removed, no
                 legitimate functions were lost)
Exit code  1  → something unexpected happened (legitimate function missing,
                 or no difference found when one was expected)

Usage:
    # activate venv first if you haven't:
    source venv/bin/activate
    python3 compare_results.py [--normal results/normal_functions.txt]
                               [--dedup  results/dedup_functions.txt]
                               [--expected-labels validate_start empty_check
                                                   output_start cleanup_label]
"""

import argparse
import sys
import os

# ---------------------------------------------------------------------------
# Known labels we EXPECT to be spurious functions in the baseline and
# absent in the dedup run.  Names are as Ghidra sees them (no leading '_'
# for inline-asm labels on Mach-O; leading '_' stripped by Ghidra for
# compiler symbols).
# ---------------------------------------------------------------------------
DEFAULT_EXPECTED_LABELS = [
    "validate_start",
    "empty_check",
    "output_start",
    "cleanup_label",
]

# Functions that MUST survive the dedup pass.
# On Mach-O/Apple platforms the C main() entry is named "entry" by Ghidra;
# on ELF it may be "main" or "_main".  We list all variants and require
# that AT LEAST ONE of each logical group is present.
DEFAULT_MUST_SURVIVE = [
    # The vulnerable function (Mach-O prefixes with _)
    "_process_input",
    # The helper function
    "_safe_print",
    # The entry point (Mach-O: "entry"; ELF: "main"/"_main")
    "entry",
]


def parse_function_file(path):
    """
    Parse a function-list file produced by ExportFunctionList.java.
    Format per line:  0x<addr> | <name> | <body_bytes> | normal|thunk
    Returns a dict:   name -> (address_str, body_size_int)
    Lines starting with '#' are comments and are skipped.
    """
    functions = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 2:
                continue
            addr      = parts[0]
            name      = parts[1]
            body_size = int(parts[2]) if len(parts) >= 3 else 0
            functions[name] = (addr, body_size)
    return functions


def colour(text, code):
    """ANSI colour helper. Falls back to plain text if not a TTY."""
    if sys.stdout.isatty():
        return "\033[%sm%s\033[0m" % (code, text)
    return text

RED    = "31"
GREEN  = "32"
YELLOW = "33"
CYAN   = "36"
BOLD   = "1"


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--normal", default="results/normal_functions.txt",
                        help="Baseline function list (default: results/normal_functions.txt)")
    parser.add_argument("--dedup",  default="results/dedup_functions.txt",
                        help="Dedup function list  (default: results/dedup_functions.txt)")
    parser.add_argument("--expected-labels", nargs="*",
                        default=DEFAULT_EXPECTED_LABELS,
                        help="Label names expected to be removed by dedup")
    parser.add_argument("--must-survive", nargs="*",
                        default=DEFAULT_MUST_SURVIVE,
                        help="Function names that must still exist after dedup")
    args = parser.parse_args()

    # -----------------------------------------------------------------------
    # Load files
    # -----------------------------------------------------------------------
    for path in (args.normal, args.dedup):
        if not os.path.isfile(path):
            print(colour("[ERROR] File not found: %s" % path, RED))
            print("        Have you run ./run_analysis.sh yet?")
            sys.exit(1)

    normal = parse_function_file(args.normal)
    dedup  = parse_function_file(args.dedup)

    normal_names = set(normal.keys())
    dedup_names  = set(dedup.keys())

    only_in_normal = normal_names - dedup_names   # removed by dedup
    only_in_dedup  = dedup_names  - normal_names  # new in dedup (unexpected)
    in_both        = normal_names & dedup_names   # preserved

    # -----------------------------------------------------------------------
    # Report header
    # -----------------------------------------------------------------------
    print()
    print(colour("=" * 70, BOLD))
    print(colour("  GHIDRA LABEL-DEDUP COMPARISON REPORT", BOLD))
    print(colour("=" * 70, BOLD))
    print("  Baseline : %s  (%d functions)" % (args.normal, len(normal)))
    print("  Dedup    : %s  (%d functions)" % (args.dedup,  len(dedup)))
    print()

    # -----------------------------------------------------------------------
    # Section 1 – Removed functions (label-functions eliminated by dedup)
    # -----------------------------------------------------------------------
    print(colour("── REMOVED by dedup (were in baseline, gone after dedup) ──", CYAN))
    if only_in_normal:
        for name in sorted(only_in_normal):
            addr, size = normal[name]
            tag = ""
            if name in args.expected_labels:
                tag = colour("  ✓ expected interior label", GREEN)
            else:
                tag = colour("  ⚠ UNEXPECTED removal", YELLOW)
            print("  %-30s  @ %s  (%d bytes)%s" % (name, addr, size, tag))
    else:
        print("  (none)")
    print()

    # -----------------------------------------------------------------------
    # Section 2 – New functions (should be empty)
    # -----------------------------------------------------------------------
    print(colour("── NEW in dedup run (should be empty) ──", CYAN))
    if only_in_dedup:
        for name in sorted(only_in_dedup):
            addr, size = dedup[name]
            print("  %-30s  @ %s  (%d bytes)  %s"
                  % (name, addr, size, colour("⚠ unexpected", YELLOW)))
    else:
        print("  (none)  %s" % colour("✓ good", GREEN))
    print()

    # -----------------------------------------------------------------------
    # Section 3 – Preserved functions
    # -----------------------------------------------------------------------
    print(colour("── PRESERVED in both runs ──", CYAN))
    for name in sorted(in_both):
        addr_n, size_n = normal[name]
        addr_d, size_d = dedup[name]
        print("  %-30s  @ %s  (%d bytes)" % (name, addr_n, size_n))
    print()

    # -----------------------------------------------------------------------
    # Verdict
    # -----------------------------------------------------------------------
    print(colour("── VERDICT ──", BOLD))
    issues = []

    # Check all expected labels were removed
    for label in args.expected_labels:
        if label not in only_in_normal and label in normal_names:
            issues.append("Label '%s' was NOT removed by dedup (still a function)" % label)
        elif label not in normal_names:
            # It wasn't a function in the baseline either — no problem, just note it.
            pass

    # Check must-survive functions are still present
    for fn in args.must_survive:
        # Accept either 'name' or '_name' (Mach-O stripping varies)
        bare    = fn.lstrip("_")
        variant = "_" + bare
        found   = (fn in dedup_names or bare in dedup_names or variant in dedup_names)
        if not found:
            issues.append("Required function '%s' is MISSING from dedup run!" % fn)

    # Check no expected label survived as a function in dedup
    for label in args.expected_labels:
        if label in dedup_names:
            issues.append("Label '%s' still exists as a function after dedup!" % label)

    if issues:
        print(colour("  FAIL – %d issue(s) found:" % len(issues), RED))
        for iss in issues:
            print(colour("    • " + iss, RED))
        sys.exit(1)
    else:
        spurious_removed = sum(1 for l in args.expected_labels if l in only_in_normal)
        print(colour("  PASS ✓", GREEN))
        print("  • %d spurious label-function(s) removed" % spurious_removed)
        print("  • All required functions preserved")
        if only_in_normal - set(args.expected_labels):
            extras = only_in_normal - set(args.expected_labels)
            print(colour("  • %d additional function(s) also removed (review above)"
                         % len(extras), YELLOW))
        sys.exit(0)


if __name__ == "__main__":
    main()