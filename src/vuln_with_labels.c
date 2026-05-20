/*
 * vuln_with_labels.c
 *
 * Demonstrates the Ghidra "label-as-function" false-duplicate problem.
 *
 * The function process_input() contains a classic stack-based buffer overflow
 * (CWE-121: Stack-based Buffer Overflow) via strcpy().
 *
 * Four global assembly labels are placed *inside* the body of process_input().
 * Because they are exported (global) symbols, Ghidra's auto-analysis will
 * create a separate Function object at each label address, causing every
 * weakness found in process_input() to be reported once per label as well.
 *
 * Compile:
 *   gcc -o bin/vuln_with_labels src/vuln_with_labels.c \
 *       -fno-stack-protector -z execstack -O0 -g0 \
 *       -Wl,--export-dynamic
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* -----------------------------------------------------------------------
 * Helper: safe_print – prints a null-terminated string.
 * Not vulnerable; exists just to give the binary more realistic structure.
 * ----------------------------------------------------------------------- */
void safe_print(const char *msg) {
    if (msg == NULL) return;
    fputs(msg, stdout);
    fputc('\n', stdout);
}

/* -----------------------------------------------------------------------
 * process_input
 *
 * VULNERABILITY: fixed-size stack buffer (64 bytes) filled with strcpy()
 * from a caller-supplied pointer with no length check.  An attacker
 * controlling `user_input` can overflow `local_buf` and overwrite the
 * saved return address.
 *
 * Inside the function body we plant four global labels using inline asm.
 * Each label marks a logical "phase" of the processing, but they are NOT
 * separate functions – they share the same stack frame and the same
 * vulnerable code path.
 * ----------------------------------------------------------------------- */
void process_input(const char *user_input) {
    char local_buf[64];   /* <-- fixed-size, no bounds check */

    /* --- phase 1: validate ------------------------------------------------ */
    __asm__ volatile (
        ".globl validate_start\n"
        "validate_start:\n"
        "nop\n"
    );
    if (user_input == NULL) {
        safe_print("[!] null input rejected");
        return;
    }

    /* --- phase 2: empty-string check -------------------------------------- */
    __asm__ volatile (
        ".globl empty_check\n"
        "empty_check:\n"
        "nop\n"
    );
    if (user_input[0] == '\0') {
        safe_print("[!] empty input rejected");
        return;
    }

    /* --- phase 3: copy (VULNERABLE) --------------------------------------- */
    __asm__ volatile (
        ".globl output_start\n"
        "output_start:\n"
        "nop\n"
    );
    strcpy(local_buf, user_input);   /* <-- CWE-121: no bounds check */

    /* --- phase 4: output -------------------------------------------------- */
    __asm__ volatile (
        ".globl cleanup_label\n"
        "cleanup_label:\n"
        "nop\n"
    );
    printf("processed: %s\n", local_buf);
}

/* -----------------------------------------------------------------------
 * main – exercise the vulnerable function
 * ----------------------------------------------------------------------- */
int main(int argc, char *argv[]) {
    if (argc < 2) {
        safe_print("usage: vuln_with_labels <input>");
        return 1;
    }
    /* Pass argv[1] directly – no length check, intentionally vulnerable */
    process_input(argv[1]);
    return 0;
}