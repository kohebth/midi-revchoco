import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import java.util.*;

public class DecompileTimersAndGpio extends GhidraScript {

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
        if (f == null) {
            println("FAILED to create func @ " + toAddr(addr));
            return;
        }
        println("\n========================================");
        println(label + " | " + f.getName() + " @ " + f.getEntryPoint() + " (sz=" + f.getBody().getNumAddresses() + ")");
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

        dumpFunc(decomp, 0x01e1099cL, "INIT_01e1099c");
        dumpFunc(decomp, 0x01e10b0eL, "UPDATE_01e10b0e");
        dumpFunc(decomp, 0x01e10c16L, "TIMER_5MS_01e10c16");
        dumpFunc(decomp, 0x01e11198L, "TIMER_10MS_01e11198");
        dumpFunc(decomp, 0x01e126b2L, "TIMER_5S_01e126b2");
        dumpFunc(decomp, 0x01e1069cL, "INIT_01e1069c");
        dumpFunc(decomp, 0x01e136a6L, "TIMER_01e136a6");
    }
}
