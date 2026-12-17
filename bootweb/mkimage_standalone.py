#!/usr/bin/env python3
"""Wrap raw ARM64 standalone binary into a 64-byte U-Boot Legacy uImage."""
import struct
import sys
import zlib

IH_MAGIC = 0x27051956
IH_OS_U_BOOT = 17
IH_ARCH_ARM64 = 22
IH_TYPE_STANDALONE = 1
IH_COMP_NONE = 0


def main():
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <in.bin> <out.uImage> <load_addr_hex>")
        return 1
    in_path, out_path, addr_s = sys.argv[1], sys.argv[2], sys.argv[3]
    addr = int(addr_s, 16)
    data = open(in_path, "rb").read()
    dcrc = zlib.crc32(data) & 0xFFFFFFFF
    name = b"F7615MV30 BootWeb".ljust(32, b"\x00")[:32]
    hdr_wo_hcrc = struct.pack(
        ">IIIIIIIBBBB32s",
        IH_MAGIC,
        0,
        0,
        len(data),
        addr,
        addr,
        dcrc,
        IH_OS_U_BOOT,
        IH_ARCH_ARM64,
        IH_TYPE_STANDALONE,
        IH_COMP_NONE,
        name,
    )
    hcrc = zlib.crc32(hdr_wo_hcrc) & 0xFFFFFFFF
    hdr = struct.pack(
        ">IIIIIIIBBBB32s",
        IH_MAGIC,
        hcrc,
        0,
        len(data),
        addr,
        addr,
        dcrc,
        IH_OS_U_BOOT,
        IH_ARCH_ARM64,
        IH_TYPE_STANDALONE,
        IH_COMP_NONE,
        name,
    )
    with open(out_path, "wb") as f:
        f.write(hdr)
        f.write(data)
    print(f"Created {out_path}: payload={len(data)} B, total={len(data)+64} B, dcrc=0x{dcrc:08x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
