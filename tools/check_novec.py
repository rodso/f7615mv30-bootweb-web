#!/usr/bin/env python3
"""Fail if an ELF contains any Advanced SIMD (NEON) / FP instruction.

U-Boot runs with FP/SIMD trapped, so one such instruction = silent sync
exception on the target.  Usage: check_novec.py file.elf
(requires: pip install capstone)
"""
import sys, struct, re
import capstone

path = sys.argv[1]
D = open(path, 'rb').read()
e_shoff = struct.unpack_from('<Q', D, 0x28)[0]
e_shentsize = struct.unpack_from('<H', D, 0x3a)[0]
e_shnum = struct.unpack_from('<H', D, 0x3c)[0]
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
reg_re = re.compile(r'(^|[\s,])([qv]\d+|v\d+\.|d\d+|s\d+|h\d+|b\d+)([\s,\.]|$)')
hits = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', D, o)
    if typ != 1 or not (flags & 4) or size == 0:
        continue
    for ins in md.disasm(D[off:off + size], addr):
        op = ins.op_str
        if reg_re.search(op) or ins.mnemonic.startswith(('fmov', 'fadd', 'fsub', 'fmul', 'fdiv', 'fcvt', 'fcmp',
                                                        'fabs', 'fneg', 'fmax', 'fmin', 'frint', 'fsqrt',
                                                        'aese', 'aesd', 'aesmc', 'aesimc', 'sha', 'pmull', 'crc32')):
            hits.append((ins.address, ins.mnemonic, op))
print("check_novec: %d FP/SIMD instruction(s)" % len(hits))
for a, m, op in hits[:25]:
    print("  0x%x: %s %s" % (a, m, op))
sys.exit(1 if hits else 0)