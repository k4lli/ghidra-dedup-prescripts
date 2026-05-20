//Exports all functions known to Ghidra to a text file.
//@category Analysis

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

import java.io.*;

public class ExportFunctionList extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("Usage: ExportFunctionList <output_file>");
            return;
        }
        String outPath = args[0];

        FunctionManager fm = currentProgram.getFunctionManager();
        int total = fm.getFunctionCount();
        println("ExportFunctionList: exporting " + total + " functions to " + outPath);

        try (PrintWriter pw = new PrintWriter(new FileWriter(outPath))) {
            pw.println("# Functions found by Ghidra in: " + currentProgram.getName());
            pw.println("# Format:  address | name | body_size_bytes | is_thunk");
            pw.println("# Total:   " + total);
            pw.println("#");
            for (Function f : fm.getFunctions(true)) {
                pw.printf("0x%s | %s | %d | %s%n",
                    f.getEntryPoint().toString(),
                    f.getName(),
                    f.getBody().getNumAddresses(),
                    f.isThunk() ? "thunk" : "normal");
            }
        }
        println("ExportFunctionList: done.");
    }
}