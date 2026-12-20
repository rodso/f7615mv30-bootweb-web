#!/usr/bin/env bash
# Build webprobe (F7615MV30 Web Recovery, U-Boot net-stack hook flavour).
#
# Requirements:
#   - zig 0.14.1 (tested)        https://ziglang.org/download/   (ZIG=/path/to/zig)
#   - python3 with `capstone`    pip install capstone            (PYTHON=python3)
#
# Usage:
#   ./build.sh                    # DHCP server is ON by default
#   ./build.sh --no-dhcp-server   # compile without the DHCP server
set -euo pipefail

ZIG="${ZIG:-zig}"
PYTHON="${PYTHON:-python3}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
BW="$ROOT/bootweb"
OUT="$ROOT/dist"
mkdir -p "$OUT"
ELF="$OUT/webprobe.elf"
BIN="$OUT/webprobe.bin"
UI="$OUT/webprobe.uImage"

# -target aarch64-freestanding-none: no libc, bare-metal ELF, load/entry 0x8f000000.
# NOTE: zig 0.14.1 ignores -mgeneral-regs-only and -ffixed-x18.
#  * NEON : guard with -fno-vectorize -fno-slp-vectorize + check_novec.py hard gate.
#  * x18  : zig uses x18 as a normal register, but U-Boot keeps gd in x18.
#           Every call into U-Boot goes through ub_call1/ub_call2 and the RX hook
#           goes through ub_rx_hook_trampoline (both in bootweb/start.S), which
#           restore x18=gd on entry and saved x18 on exit.
FLAGS=(
  cc -target aarch64-freestanding-none -std=c11 -Os -ffreestanding
  -fno-builtin -fno-stack-protector -fno-pic -fno-pie -mstrict-align
  -mgeneral-regs-only -fno-vectorize -fno-slp-vectorize -ffixed-x18
  -Wall -Wextra -nostdlib -static
  -DBW_WEB_PROBE
  -T "$BW/bootweb.ld"
  "$BW/start.S" "$BW/main.c" "$BW/hw.c" "$BW/ubi_flash.c"
  "$BW/web/web_f7615_main.c" "$BW/web/web_net.c"
  "$BW/web/web_flash_f7615.c"
  -o "$ELF"
)
if [[ "${1:-}" == "--no-dhcp-server" ]]; then
  FLAGS+=(-DNO_DHCP_SERVER)
fi

echo "Compiling $ELF with zig ..."
"$ZIG" "${FLAGS[@]}"
"$ZIG" objcopy --output-target binary "$ELF" "$BIN"

# Hard gate: no NEON/FP instruction may exist anywhere in the image (U-Boot traps FP/SIMD).
"$PYTHON" "$ROOT/tools/check_novec.py" "$ELF"

"$PYTHON" "$BW/mkimage_standalone.py" "$BIN" "$UI" "0x8f000000"

echo "DONE: $UI ($(stat -c%s "$UI" 2>/dev/null || wc -c < "$UI") bytes)"
sha256sum "$UI" 2>/dev/null || true