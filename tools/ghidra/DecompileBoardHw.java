import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import java.util.*;

public class DecompileBoardHw extends GhidraScript {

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

    private void dumpFunc(DecompInterface decomp, long addr) {
        Function f = ensureFunc(addr);
        if (f == null) {
            println("FAILED to create func @ " + toAddr(addr));
            return;
        }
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

        long[] targets = new long[] {
            0x01e018d6L,
            0x01e01908L,
            0x01e01936L,
            0x01e0196cL,
            0x01e0197aL,
            0x01e01988L,
            0x01e019ceL,
            0x01e01a0cL,
            0x01e01a18L,
            0x01e124acL, // tail of midi_route_state_machine after bad instruction
        };
        for (long t : targets) {
            dumpFunc(decomp, t);
        }

        // Also check what's right after 0x01e01a18 (maybe timer callbacks!)
        println("\n=== Disassembling 0x01e01a18..0x01e02000 for callbacks ===");
        DisassembleCommand dcmd = new DisassembleCommand(toAddr(0x01e01a18L), null, true);
        dcmd.applyTo(currentProgram, monitor);
    }
}
