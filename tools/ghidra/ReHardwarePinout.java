import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import java.util.*;

public class ReHardwarePinout extends GhidraScript {

    private String decodePin(long pin) {
        if (pin >= 0 && pin < 16) return String.format("PA%02d (%d)", pin, pin);
        if (pin >= 16 && pin < 32) return String.format("PB%02d (%d)", pin - 16, pin);
        if (pin >= 32 && pin < 48) return String.format("PC%02d (%d)", pin - 32, pin);
        if (pin >= 48 && pin < 64) return String.format("PD%02d (%d)", pin - 48, pin);
        return String.format("pin=%d (0x%x)", pin, pin);
    }

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();

        println("=== 1. Key Sinco String XREFs ===");
        long[] strAddrs = new long[] {
            0x01e166fcL, // sinco
            0x01e1679cL, // JLAISDKsincoaudio
            0x01e167b9L, // midi_route
            0x01e16a12L, // FootCtrl_051
        };
        for (long sa : strAddrs) {
            Address a = toAddr(sa);
            println(String.format("String @ 0x%08x:", sa));
            for (Reference r : rm.getReferencesTo(a)) {
                Function f = fm.getFunctionContaining(r.getFromAddress());
                println("  from " + r.getFromAddress() + " in " + (f != null ? f.getName() + "@" + f.getEntryPoint() : "NO_FUNC"));
            }
        }

        println("\n=== 2. Direct MMIO Accesses to PORTA..D (0x1e5000..0x1e50ff) & ADC (0x1e3100..0x1e31ff) ===");
        Map<Address, Set<String>> funcMmio = new TreeMap<>();
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            for (int i = 0; i < ins.getNumOperands(); i++) {
                Object[] objs = ins.getOpObjects(i);
                for (Object o : objs) {
                    long val = -1;
                    if (o instanceof Scalar) {
                        val = ((Scalar) o).getUnsignedValue();
                    } else if (o instanceof Address) {
                        val = ((Address) o).getOffset();
                    }
                    String tag = null;
                    if (val >= 0x1e5000L && val <= 0x1e50ffL) {
                        int port = (int)((val - 0x1e5000L) / 0x40);
                        int reg = (int)((val - 0x1e5000L) % 0x40);
                        String[] pnames = {"PORTA", "PORTB", "PORTC", "PORTD"};
                        String[] rnames = {"OUT", "IN", "DIR", "DIE", "PU", "PD", "HD0", "HD", "DIEH"};
                        String pn = port < 4 ? pnames[port] : "PORT?";
                        String rn = (reg % 4 == 0 && reg / 4 < rnames.length) ? rnames[reg / 4] : String.format("+0x%x", reg);
                        tag = pn + "." + rn + String.format("(0x%x)", val);
                    } else if (val >= 0x1e3100L && val <= 0x1e313fL) {
                        tag = String.format("ADC+0x%x(0x%x)", val - 0x1e3100L, val);
                    } else if (val >= 0x1e5200L && val <= 0x1e523fL) {
                        tag = String.format("PLED+0x%x(0x%x)", val - 0x1e5200L, val);
                    }
                    if (tag != null) {
                        Function f = fm.getFunctionContaining(ins.getAddress());
                        Address key = f != null ? f.getEntryPoint() : ins.getAddress();
                        funcMmio.computeIfAbsent(key, k -> new LinkedHashSet<>()).add(tag);
                    }
                }
            }
        }
        for (Map.Entry<Address, Set<String>> e : funcMmio.entrySet()) {
            Function f = fm.getFunctionAt(e.getKey());
            String fname = f != null ? f.getName() : "RAW";
            int callers = 0;
            if (f != null) {
                for (Reference r : rm.getReferencesTo(f.getEntryPoint())) {
                    if (r.getReferenceType().isCall()) callers++;
                }
            }
            println(String.format("  %s @ %s (callers=%d): %s", fname, e.getKey(), callers, e.getValue()));
        }

        println("\n=== 3. Functions in Sinco App Region (0x01e0d000..0x01e14000) ===");
        FunctionIterator fit = fm.getFunctions(toAddr(0x01e0d000L), true);
        while (fit.hasNext() && !monitor.isCancelled()) {
            Function f = fit.next();
            long ep = f.getEntryPoint().getOffset();
            if (ep >= 0x01e14000L) break;
            long sz = f.getBody().getNumAddresses();
            Set<String> callees = new LinkedHashSet<>();
            for (Function c : f.getCalledFunctions(monitor)) {
                callees.add(c.getName() + "@" + c.getEntryPoint());
            }
            println(String.format("  %s @ 0x%08x (sz=%d) -> %s", f.getName(), ep, sz, callees));
        }
    }
}
