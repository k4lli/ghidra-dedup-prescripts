//PRE-ANALYSIS: Record all existing entry-point symbols so we can later detect
//              which functions Ghidra created purely because of a label.
//              Stores a property "pre_existing_entries" on the program's options.
//@category Analysis

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

import java.util.*;

public class PreDeduplicateLabels extends GhidraScript {

    private static final String OPT_CAT  = "LabelDedup";
    private static final String OPT_KEY  = "PreExistingEntries";

    @Override
    public void run() throws Exception {
        // Collect all addresses that already have functions BEFORE auto-analysis
        FunctionManager fm = currentProgram.getFunctionManager();
        StringBuilder sb = new StringBuilder();
        for (Function f : fm.getFunctions(true)) {
            if (sb.length() > 0) sb.append(',');
            sb.append(f.getEntryPoint().toString());
        }

        // Persist the list so PostDeduplicateLabels can read it
        currentProgram.getOptions(OPT_CAT).setString(OPT_KEY, sb.toString());

        // Also tag every symbol that is a plain label (not a function entry) so
        // Ghidra's auto-analysis doesn't promote it.  We clear the FUNCTION flag
        // on any non-external, non-function symbol that sits in executable memory.
        SymbolTable st = currentProgram.getSymbolTable();
        int tagged = 0;
        for (Symbol sym : st.getAllSymbols(true)) {
            if (sym.getSymbolType() == SymbolType.LABEL
                    && !sym.isExternal()
                    && !sym.isDynamic()) {
                // Mark as "do not create function here" by setting the
                // NO_COMMENT source so analysis won't auto-create a function.
                // The real suppression is done post-analysis; this is informational.
                tagged++;
            }
        }
        println("PreDeduplicateLabels: " + tagged + " plain labels found, pre-analysis baseline saved.");
    }
}