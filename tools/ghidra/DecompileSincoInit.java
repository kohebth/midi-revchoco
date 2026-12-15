import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;

public class DecompileSincoInit extends GhidraScript {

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

    private void dumpFunc(DecompInterface decomp, Function f) {
        if (f == null) return;
        println("\n========================================");
        println("FUNC " + f.getName() + " @ " + f.getEntryPoint() + " (sz=" + f.getBody().getNumAddresses() + ")");
        println("========================================");
        DecompileResults res = decomp.decompileFunction(f, 20, monitor);
        if (res.decompileCompleted()) {
            println(res.getDecompiledFunction().getC());
        } else {
            println("DECOMPILE FAILED: " + res.getErrorMessage());
        }
    }

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        // 1. Disassemble gpio port_table function around 0x01e00824
        Function fSm = ensureFunc(0x01e12376L);
        Function fEv = ensureFunc(0x01e12574L);

        dumpFunc(decomp, fSm);
        dumpFunc(decomp, fEv);

        // 2. Also decompile direct callees of fSm inside 0x01e0d000..0x01e14500
        Set<Function> seen = new LinkedHashSet<>();
        if (fSm != null) {
            for (Function c : fSm.getCalledFunctions(monitor)) {
                long ep = c.getEntryPoint().getOffset();
                if (ep >= 0x01e0c000L && ep < 0x01e15000L && seen.add(c)) {
                    dumpFunc(decomp, c);
                }
            }
        }
    }
}
