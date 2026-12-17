#!/usr/bin/env python3
"""List instructions in an ELF that touch x18/w18.

U-Boot (arm64) keeps its global data pointer (gd) in x18, so *any* access to
x18 inside the standalone app is fine ONLY if it is isolated by the asm
wrappers in bootweb/start.S (ub_call1 / ub_call2 / ub_rx_hook_trampoline).
The C code compiled by zig cc DOES use x18 as an ordinary register (zig
ignores -ffixed-x18); this audit print is informational.
Usage: check_x18.py file.elf   (requires: pip install capstone)
"""
import sys, struct
import capstone

p = sys.argv[1]
D = open(p, 'rb').read()
shoff = struct.unpack_from('<Q', D, 0x28)[0]
shentsize = struct.unpack_from('<H', D, 0x3a)[0]
shnum = struct.unpack_from('<H', D, 0x3c)[0]
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
refs = []
for i in range(shnum):
    o = shoff + i * shentsize
    nm, typ, flags, addr, off, size, link, info, align, es = struct.unpack_from('<IIQQQQIIQQ', D, o)
    if typ == 1 and (flags & 4):
        for x in md.disasm(D[off:off + size], addr):
            ops = [t.strip() for t in x.op_str.split(',')]
            if any(t in ('x18', 'w18') for t in ops):
                refs.append((x.address, x.mnemonic, x.op_str))
for a, m, o in refs:
    print("  0x%x: %s %s" % (a, m, o))
print("total x18 refs:", len(refs))