//POST-ANALYSIS: Remove spurious functions that Ghidra created at plain
//               assembly labels, then repair cross-references.
//
// On AArch64 / Mach-O (and similar), Ghidra splits a function body at
// every exported (.globl) label, creating a separate Function object per
// label.  These "label-functions":
//
//   • Are ADDRESS-ADJACENT to the preceding function (the preceding function's
//     last byte is at exactly (entry - 1), so no gap between bodies).
//   • Have zero incoming CALL-type references.
//
// This is reliable because:
//   - Genuine separate functions have a gap or are placed non-consecutively.
//   - Inline-asm labels produce zero-gap splits.
//   - A label-function is never directly called via BL.
//
// Repair: any stray CALL references that somehow point at a removed
// function are redirected to the nearest preceding real function.
//@category Analysis

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

import java.util.*;

public class PostDeduplicateLabels extends GhidraScript {

    @Override
    public void run() throws Exception {
        FunctionManager  fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();

        // ── 1. Snapshot & sort all functions by address ────────────────────
        List<Function> allFunctions = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            allFunctions.add(f);
        }
        allFunctions.sort(Comparator.comparing(Function::getEntryPoint));

        // ── 2. Identify spurious label-functions ───────────────────────────
        //
        // A function F (index i > 0) is spurious when ALL of:
        //   (a) Its entry point is IMMEDIATELY after the last byte of the
        //       preceding function in the sorted list (no address gap).
        //   (b) F has zero incoming CALL-type references.
        //   (c) F is not a thunk and not external.

        // Well-known entry-point names that the OS jumps to without a CALL.
        Set<String> entryNames = new HashSet<>(Arrays.asList(
            "entry", "_entry", "main", "_main", "start", "_start",
            "__start", "_libc_start_main", "WinMain", "wWinMain"
        ));

        List<Function> spurious = new ArrayList<>();

        for (int i = 1; i < allFunctions.size(); i++) {
            Function f = allFunctions.get(i);
            if (f.isThunk() || f.isExternal()) continue;
            // Never remove well-known OS entry points
            if (entryNames.contains(f.getName())) continue;

            Address entry = f.getEntryPoint();

            // (a) Adjacency: the function at index i-1 (whether spurious or
            //     not) must end at exactly entry - 1.  This handles chains of
            //     consecutive label-splits correctly.
            Function preceding = allFunctions.get(i - 1);

            // The preceding function's body must end at exactly entry - 1.
            Address precedingMax = preceding.getBody().getMaxAddress();
            boolean adjacent = false;
            try {
                adjacent = precedingMax.add(1).equals(entry);
            } catch (AddressOutOfBoundsException e) {
                // wrap-around – not adjacent
            }

            if (!adjacent) continue;

            // (b) No incoming CALL references
            boolean hasCaller = false;
            for (Reference ref : rm.getReferencesTo(entry)) {
                if (ref.getReferenceType().isCall()) {
                    hasCaller = true;
                    break;
                }
            }

            println("PostDeduplicateLabels: candidate '" + f.getName()
                + "' @ " + entry
                + "  adjacent_to='" + preceding.getName() + "'"
                + "  hasCaller=" + hasCaller);

            if (hasCaller) continue;

            spurious.add(f);
        }

        // ── 3. Remove spurious functions & repair xrefs ───────────────────
        int removed       = 0;
        int xrefsRepaired = 0;

        for (Function bad : spurious) {
            Address badEntry = bad.getEntryPoint();

            // Find nearest preceding non-spurious function
            Function predecessor = null;
            for (Function f : allFunctions) {
                if (f.equals(bad)) break;
                if (!spurious.contains(f)) predecessor = f;
            }

            // Redirect any stray CALL references to the predecessor
            if (predecessor != null) {
                for (Reference ref : rm.getReferencesTo(badEntry)) {
                    if (ref.getReferenceType().isCall()) {
                        rm.addMemoryReference(
                            ref.getFromAddress(),
                            predecessor.getEntryPoint(),
                            ref.getReferenceType(),
                            ref.getSource(),
                            ref.getOperandIndex());
                        rm.delete(ref);
                        xrefsRepaired++;
                    }
                }
            }

            println("PostDeduplicateLabels: removing '" + bad.getName()
                + "' at " + badEntry
                + (predecessor != null
                    ? " (address-adjacent split of '" + predecessor.getName() + "')"
                    : " (no predecessor found)"));

            fm.removeFunction(badEntry);
            removed++;
        }

        println("PostDeduplicateLabels: removed " + removed
            + " spurious label-function(s), repaired " + xrefsRepaired
            + " cross-reference(s).");
    }
}