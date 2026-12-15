// Map initialized .data (0x11200) and .data_code (0x15F80) from app.bin into RAM,
// matching _start @ 0x01E00120, and disassemble .data_code + entry points.
//@category ChocolateFW

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;

import java.util.*;

public class MapRamAndSurvey extends GhidraScript {

    @Override
    public void run() throws Exception {
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Memory mem = currentProgram.getMemory();
        Address flashBase = space.getAddress(0x01E00120L);
        MemoryBlock flash = mem.getBlock(flashBase);

        // Remove placeholder RAM0 if it overlaps
        MemoryBlock oldRam = mem.getBlock("RAM0");
        if (oldRam != null) {
            mem.removeBlock(oldRam, monitor);
        }

        // Exact layout from _start @ 0x01E00120:
        //   .stack/tlb: 0x10000 .. 0x11200 (uninit)
        //   .data:      0x11200, size 0x0D5C  <- flash 0x01E21A74
        //   .bss:       0x11F60, size 0x400C  (uninit)
        //   .data_code: 0x15F80, size 0x1644  <- flash 0x01E227D0
        //   .heap:      0x175C4 .. 0x32600    (uninit)
        addUninit(mem, "RAM_LOW", space.getAddress(0x10000L), 0x1200L, true, true, false);

        byte[] dataBytes = new byte[0x0D5C];
        flash.getBytes(space.getAddress(0x01E21A74L), dataBytes);
        addInit(mem, "RAM_DATA", space.getAddress(0x11200L), dataBytes, true, true, false);

        addUninit(mem, "RAM_BSS", space.getAddress(0x11F60L), 0x4020L, true, true, false);

        byte[] codeBytes = new byte[0x1644];
        flash.getBytes(space.getAddress(0x01E227D0L), codeBytes);
        addInit(mem, "RAM_DATA_CODE", space.getAddress(0x15F80L), codeBytes, true, true, true);

        addUninit(mem, "RAM_HEAP", space.getAddress(0x175C4L), 0x32600L - 0x175C4L, true, true, true);

        // Disassemble main target 0x01E0B0C0 and key startup calls
        long[] entries = new long[] { 0x01E00120L, 0x01E0B096L, 0x01E0C010L, 0x01E0F494L, 0x01E08876L, 0x01E0B0C0L };
        for (long e : entries) {
            Address a = space.getAddress(e);
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            if (getFunctionAt(a) == null) createFunction(a, null);
        }

        // Report calls to MaskROM symbols (0x0117xxx)
        println("\n=== MaskROM calls observed ===");
        Map<String, Integer> romCalls = new TreeMap<>();
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
            long off = s.getAddress().getOffset();
            if (off >= 0x117000L && off < 0x118000L) {
                int cnt = 0;
                ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(s.getAddress());
                while (it.hasNext()) { it.next(); cnt++; }
                if (cnt > 0) romCalls.put(s.getName() + "@" + s.getAddress(), cnt);
            }
        }
        for (Map.Entry<String, Integer> e : romCalls.entrySet()) {
            println(String.format("  %-40s %d refs", e.getKey(), e.getValue()));
        }

        // Report xrefs to key strings & descriptors now that RAM_DATA / RAM_DATA_CODE are mapped
        long[] watch = new long[] {
            0x01E1695CL, // USB Device Descriptor
            0x01E16BD8L, // HID Report Descriptor
            0x01E16A12L, // "FootCtrl_051"
            0x01E167B9L, // "midi_route"
            0x01E1679CL, // "JLAISDKsincoaudio"
            0x01E1683FL, // "pilot_lamp_io"
            0x01E1674EL, // "reset_io"
            0x01E16760L, // "power_io"
        };
        println("\n=== Watchpoint xrefs (incl. pointer scan in flash/RAM_DATA) ===");
        for (long w : watch) {
            Address a = space.getAddress(w);
            List<String> hits = new ArrayList<>();
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
            while (it.hasNext()) hits.add(it.next().getFromAddress().toString());
            // Also scan 4-byte little-endian pointers in flash and RAM_DATA
            byte[] pat = new byte[] {
                (byte)(w & 0xFF), (byte)((w >> 8) & 0xFF),
                (byte)((w >> 16) & 0xFF), (byte)((w >> 24) & 0xFF)
            };
            for (MemoryBlock blk : new MemoryBlock[] { flash, mem.getBlock("RAM_DATA") }) {
                if (blk == null) continue;
                Address found = mem.findBytes(blk.getStart(), blk.getEnd(), pat, null, true, monitor);
                while (found != null) {
                    hits.add("ptr@" + found);
                    found = mem.findBytes(found.add(1), blk.getEnd(), pat, null, true, monitor);
                }
            }
            println(String.format("  %s -> %s", a, hits));
        }

        int fnCount = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) fnCount++;
        println("\nFunctions after RAM mapping: " + fnCount);
    }

    private void addUninit(Memory mem, String name, Address start, long size,
                           boolean r, boolean w, boolean x) throws Exception {
        if (mem.getBlock(name) != null) mem.removeBlock(mem.getBlock(name), monitor);
        MemoryBlock b = mem.createUninitializedBlock(name, start, size, false);
        b.setRead(r); b.setWrite(w); b.setExecute(x);
    }

    private void addInit(Memory mem, String name, Address start, byte[] data,
                         boolean r, boolean w, boolean x) throws Exception {
        if (mem.getBlock(name) != null) mem.removeBlock(mem.getBlock(name), monitor);
        MemoryBlock b = mem.createInitializedBlock(name, start, new java.io.ByteArrayInputStream(data), data.length, monitor, false);
        b.setRead(r); b.setWrite(w); b.setExecute(x);
    }
}
