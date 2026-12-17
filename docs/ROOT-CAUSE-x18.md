# Root cause: why "received TCP SYN → hang" (x18 / gd clobber) — diagnostic trail

## Symptom

With the U-Boot net hook in place (`net_process_received_packet` patched → `web_packet_hook`):

- `eth_init` runs; banner prints; WDT armed.
- First TCP SYN arrives: sometimes a marker print or two, then **silence**; 30 s later WDT resets the board. No crash log (data abort inside U-Boot error path also dies).
- It looked like a NEON/FP trap at first (zig ignores `-mgeneral-regs-only`).

## What it actually was

1. Disassembly of the failing path showed the C code writing **x18**:
   `parse_content_length`: `f2031faa` = `mov x18, xzr`, and later a loop using x18.
2. On **arm64 U-Boot, x18 is the fixed register holding `gd`** (global data pointer: bdinfo, net state, eth device, …).
3. `zig 0.14.1 cc` **ignores `-ffixed-x18`** (and `-mgeneral-regs-only`), unlike GCC. It treats x18 as an ordinary callee-saved register and reuses it.
4. So after any C helper touched x18, the very next call into U-Boot (`puts`, `eth_send`, `net_loop` internals…) dereferenced a bogus gd → synchronous data abort → hang.
5. NEON was *not* the root cause (zig does emit FP/SIMD, so the gates stay in place anyway).

## Fix (in `bootweb/start.S` + wrappers in `web_f7615_main.c`)

- `_start` saves the incoming U-Boot context once: original x18 (`gd`) at `_uboot_ctx+96`, original `sp` at `+104`.
- `ub_call1(fn, a0)` / `ub_call2(fn, a0, a1)`:
  save caller x18 / lr; `ldr x18, [ctx+96]`; `blr fn`; restore x18 / lr; `ret`.
- RX hook: U-Boot calls the patched `net_process_received_packet` via `br x16` → `ub_rx_hook_trampoline`:
  saves U-Boot's x18/lr, sets `x18 = gd` (needed by `web_packet_hook` → `web_puts`/`web_eth_tx` → U-Boot), calls `web_packet_hook(pkt, len)`, then restores U-Boot x18 and returns to U-Boot caller. (`web_packet_hook` is non-static.)
- `get_gd()` now reads `_uboot_ctx[12]` (i.e. the saved x18) instead of relying on the register.
- `web_net.c` temporary markers (m1..m5, tx pre/post, SYN-ACK done) were removed after verification; `[WEB] TCP SYN / ESTAB / DATA / HTTP GET / -> 200 OK` remain.

## Verification sequence (RAM boot via TFTP → `bootm 0x8f000000`, no NAND write)

```
[WEB] TCP SYN → m1..m5 → tx pre/post → SYN-ACK done → ESTAB → DATA → HTTP GET / -> 200 OK
```
Response: 890 bytes = 99 header + 791-byte HTML (`</html>` complete).

Then flashed to NAND `0x200000` (`nand erase/write`, `cmp.b` same) and cold-booted from NAND:
banner once, HTTP 200 ×14 in 90 s (first at ~20 s after reset; earlier probe failures are the ~15 s `eth_init` window), ping OK.

## Other latched-in lessons

- **`net_loop()` returns here.** Disassembly at `g_base+0x6d09c`: when `eth_rx()` sees nothing / netdev state error it calls `eth_init()` and *returns*. The entry loop must re-enter `net_loop(99)` forever; the only exit is `POST /reboot` (hook sets `net_state = NETLOOP_SUCCESS`).
- **WDT self-heal.** `WDT0` at `0x14f09000`: config `+0x04` (KEY | 0x1f00), load `+0x08` (KEY | count `0x77ff` ≈ 30 s), feed `+0x18` (KEY | (r ^ 0x3c)), lock `+0x1c`. Route bit: `TOPCRM 0x10e10000+0x208 bit4`; `LSP1CRPM 0x14f00000+0x34 |= 3`. Fed from `web_packet_hook`; stopped with `wdt_stop()` before returning to U-Boot for flashing.
- **Link speed.** U-Boot's smac driver only receives at **1000M**; RTL8226 auto-negotiating with a PC 2.5G NIC at 2.5 Gbps results in "boot loop every 30 s, no RX". Force the PC NIC to 1.0 Gbps full duplex during tests.
- **`-fno-vectorize -fno-slp-vectorize` + `check_novec.py`** stay — U-Boot runs with FP/SIMD trapped and zig emits them unless vectorisation is disabled.
- **DHCP server** in `web_net.c` is behind `WEB_ENABLE_DHCP_SERVER`, off by default — a leasing DHCP server on the dev LAN (192.168.0.0/24) pollutes the network.