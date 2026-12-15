import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;

public class Find7SegFont extends GhidraScript {

    private Function ensureFunc(long addr) {
        Address a = toAddr(addr);
        FunctionManager fm = currentProgram.getFunctionManager();
        Function f = fm.getFunctionAt(a);
        if (f != null) return f;
        DisassembleCommand dcmd = new DisassembleCommand(a, null, true);
        dcmd.applyTo(currentProgram, monitor);
        CreateFunctionCmd fcmd = new CreateFunctionCmd(a);
        fcmd.applyTo(currentProgram, monitor);
        return fm.getFunctionAt(a);
    }

    private void dumpFunc(DecompInterface decomp, long addr, String label) {
        Function f = ensureFunc(addr);
        if (f == null) return;
        println("\n========================================");
        println(label + " | " + f.getName() + " @ " + f.getEntryPoint());
        println("========================================");
        DecompileResults res = decomp.decompileFunction(f, 20, monitor);
        if (res.decompileCompleted()) {
            println(res.getDecompiledFunction().getC());
        }
    }

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        dumpFunc(decomp, 0x01e11c72L, "MODE0_INIT");
        dumpFunc(decomp, 0x01e11c86L, "MODE1_INIT");
        dumpFunc(decomp, 0x01e11c9aL, "MODE2_INIT");
        dumpFunc(decomp, 0x01e11cccL, "MODE7_INIT");

        // Also decompile callees of MODE0_INIT
        Function f0 = ensureFunc(0x01e11c72L);
        if (f0 != null) {
            for (Function c : f0.getCalledFunctions(monitor)) {
                dumpFunc(decomp, c.getEntryPoint().getOffset(), "CALLEE_OF_MODE0");
            }
        }
    }
}
