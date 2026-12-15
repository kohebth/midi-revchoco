// Headless survey of FootCtrl_051 app.bin (BR25 / pi32v2).
// Loads BR25 maskrom_stubs.ld symbols, disassembles entry point, and reports
// functions, string xrefs, USB descriptor xrefs, and BR25 peripheral MMIO refs.
//@category ChocolateFW

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

public class SurveyFootCtrl extends GhidraScript {

    @Override
    public void run() throws Exception {
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Memory mem = currentProgram.getMemory();
        SymbolTable sym = currentProgram.getSymbolTable();

        // 1. Add uninitialized memory blocks for RAM0, MaskROM, LSB/HSB peripherals
        addBlockIfMissing(mem, "RAM0", space.getAddress(0x0010000L), 0x22600L, true, true, true);
        addBlockIfMissing(mem, "MaskROM", space.getAddress(0x0110000L), 0x8000L, true, false, true);
        addBlockIfMissing(mem, "LSB_PERIPH", space.getAddress(0x01E0000L), 0x10000L, true, true, false);
        addBlockIfMissing(mem, "HSB_PERIPH", space.getAddress(0x01F0000L), 0x10000L, true, true, false);

        // 2. Load MaskROM symbols from SDK maskrom_stubs.ld
        String sdkDir = System.getenv("SDK_DIR");
        Path stubs = (sdkDir != null && !sdkDir.isEmpty())
            ? Paths.get(sdkDir, "cpu/br25/maskrom_stubs.ld")
            : Paths.get("third_party/fw-AC63_BT_SDK/cpu/br25/maskrom_stubs.ld");
        int loadedSyms = 0;
        if (Files.exists(stubs)) {
            Pattern p = Pattern.compile("^\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*ABSOLUTE\\((0x[0-9a-fA-F]+)\\)\\s*;");
            for (String line : Files.readAllLines(stubs)) {
                Matcher m = p.matcher(line);
                if (m.find()) {
                    String name = m.group(1);
                    long addrVal = Long.decode(m.group(2));
                    Address a = space.getAddress(addrVal);
                    try {
                        sym.createLabel(a, name, SourceType.USER_DEFINED);
                        loadedSyms++;
                    } catch (Exception ignored) {}
                }
            }
        }
        println("Loaded MaskROM symbols: " + loadedSyms);

        // 3. Disassemble from entry point 0x01E00120
        Address entry = space.getAddress(0x01E00120L);
        DisassembleCommand dcmd = new DisassembleCommand(entry, null, true);
        dcmd.applyTo(currentProgram, monitor);
        createFunction(entry, "_start");

        // Print first 35 instructions at _start
        println("\n=== _start @ 0x01E00120 ===");
        Instruction ins = currentProgram.getListing().getInstructionAt(entry);
        for (int i = 0; i < 35 && ins != null; i++) {
            println(String.format("  %s:  %-28s  ; %s",
                ins.getAddress(), ins.toString(),
                Arrays.toString(ins.getReferencesFrom())));
            ins = ins.getNext();
        }

        // 4. Summary of functions & defined instructions
        int fnCount = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) fnCount++;
        int insCount = 0;
        for (Instruction ii : currentProgram.getListing().getInstructions(true)) insCount++;
        println("\nTotal instructions: " + insCount + ", functions: " + fnCount);

        // 5. Key targets: USB descriptors & interesting strings
        long[] watchAddrs = new long[] {
            0x01E1695CL, // USB Device Descriptor
            0x01E16BD8L, // HID Report Descriptor (297 bytes)
        };
        println("\n=== Xrefs to USB/HID descriptors ===");
        for (long a : watchAddrs) {
            Address addr = space.getAddress(a);
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(addr);
            int cnt = 0;
            while (refs.hasNext()) {
                Reference r = refs.next();
                Function f = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                println(String.format("  %s <- %s (%s) in %s", addr, r.getFromAddress(), r.getReferenceType(),
                    f != null ? f.getName() + "@" + f.getEntryPoint() : "no-fn"));
                cnt++;
            }
            if (cnt == 0) println("  " + addr + " <- (no direct xrefs yet)");
        }

        // 6. Search for key ASCII strings and print their VAs and xrefs
        String[] needles = new String[] {
            "FootCtrl_051", "midi_route", "JLAISDKsincoaudio", "pilot_lamp_io",
            "reset_io", "power_io", "rcsp_task", "multi_conn", "cfg_tool.bin"
        };
        println("\n=== Key strings & xrefs ===");
        MemoryBlock block = mem.getBlock(entry);
        byte[] bytes = new byte[(int) block.getSize()];
        block.getBytes(block.getStart(), bytes);
        for (String s : needles) {
            byte[] nb = s.getBytes("ISO-8859-1");
            int idx = indexOf(bytes, nb, 0);
            while (idx >= 0) {
                Address sa = entry.add(idx);
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(sa);
                List<String> rs = new ArrayList<>();
                while (refs.hasNext()) {
                    Reference r = refs.next();
                    rs.add(r.getFromAddress().toString());
                }
                println(String.format("  %-20s @ %s  xrefs=%s", s, sa, rs));
                idx = indexOf(bytes, nb, idx + 1);
            }
        }
    }

    private void addBlockIfMissing(Memory mem, String name, Address start, long size,
                                   boolean r, boolean w, boolean x) throws Exception {
        if (mem.getBlock(name) != null) return;
        MemoryBlock b = mem.createUninitializedBlock(name, start, size, false);
        b.setRead(r);
        b.setWrite(w);
        b.setExecute(x);
    }

    private int indexOf(byte[] hay, byte[] needle, int from) {
        outer:
        for (int i = from; i <= hay.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }
}
