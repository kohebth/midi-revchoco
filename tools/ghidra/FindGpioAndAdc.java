import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;

public class FindGpioAndAdc extends GhidraScript {

    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        println("=== 1. XREFs to port_table @ 0x01e00b00..0x01e00b10 ===");
        Set<Function> gpioFuncs = new LinkedHashSet<>();
        for (long a = 0x01e00b00L; a <= 0x01e00b10L; a += 4) {
            for (Reference r : rm.getReferencesTo(toAddr(a))) {
                Function f = fm.getFunctionContaining(r.getFromAddress());
                println("  ref to " + toAddr(a) + " from " + r.getFromAddress() + " in " + (f != null ? f.getName() + "@" + f.getEntryPoint() : "NO_FUNC"));
                if (f != null) gpioFuncs.add(f);
            }
        }

        // Also scan functions in 0x01e00500..0x01e01400 (around port_table) to catch all gpio_* helpers
        println("\n=== 2. Functions around port_table (0x01e00800..0x01e01500) ===");
        FunctionIterator fit = fm.getFunctions(toAddr(0x01e00800L), true);
        while (fit.hasNext() && !monitor.isCancelled()) {
            Function f = fit.next();
            if (f.getEntryPoint().getOffset() >= 0x01e01500L) break;
            int callers = 0;
            for (Reference r : rm.getReferencesTo(f.getEntryPoint())) {
                if (r.getReferenceType().isCall()) callers++;
            }
            println(String.format("  %s @ %s (sz=%d, callers=%d)", f.getName(), f.getEntryPoint(), f.getBody().getNumAddresses(), callers));
        }

        println("\n=== 3. Decompile port_table functions ===");
        for (Function f : gpioFuncs) {
            println("\n--- " + f.getName() + " @ " + f.getEntryPoint() + " ---");
            DecompileResults res = decomp.decompileFunction(f, 15, monitor);
            if (res.decompileCompleted()) {
                println(res.getDecompiledFunction().getC());
            }
        }

        println("\n=== 4. Functions around JL_ADC (0x01e0be00..0x01e0c200) ===");
        fit = fm.getFunctions(toAddr(0x01e0be00L), true);
        while (fit.hasNext() && !monitor.isCancelled()) {
            Function f = fit.next();
            if (f.getEntryPoint().getOffset() >= 0x01e0c200L) break;
            int callers = 0;
            List<String> callerList = new ArrayList<>();
            for (Reference r : rm.getReferencesTo(f.getEntryPoint())) {
                if (r.getReferenceType().isCall()) {
                    callers++;
                    Function cf = fm.getFunctionContaining(r.getFromAddress());
                    callerList.add(cf != null ? cf.getName() + "@" + cf.getEntryPoint() : r.getFromAddress().toString());
                }
            }
            println(String.format("  %s @ %s (sz=%d, callers=%d): %s", f.getName(), f.getEntryPoint(), f.getBody().getNumAddresses(), callers, callerList));
        }

        println("\n=== 5. Callers of port_table GPIO functions ===");
        for (Function f : gpioFuncs) {
            Set<String> callers = new LinkedHashSet<>();
            for (Reference r : rm.getReferencesTo(f.getEntryPoint())) {
                Function cf = fm.getFunctionContaining(r.getFromAddress());
                if (cf != null) {
                    callers.add(cf.getName() + "@" + cf.getEntryPoint());
                } else {
                    callers.add("RAW@" + r.getFromAddress());
                }
            }
            println(f.getName() + "@" + f.getEntryPoint() + " called by (" + callers.size() + "): " + callers);
        }
    }
}
