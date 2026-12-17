# F7615MV30 Web Recovery (U-Boot net-stack hook edition) — `webprobe`

ZTE F7615MV30 (ZX279133, U-Boot 2021.01) web recovery console that **actually gets a working HTTP server on this board**.

The original bare-metal BootWeb port could not bring up the NIC on ZX279133 (the F7610U switch-register path hangs the bus), so it fell back to TFTP rescue. This edition takes a different route: it rides **U-Boot's own Ethernet stack** (`net_loop` → `eth_init`/`eth_rx` → `net_process_received_packet`) and hooks the receive callback, then serves a minimal HTTP page from the hook.

```
http://192.168.0.250/          (bench profile, fixed)
LAN side assumed 192.168.0.205 / 255.255.255.0
```

---

## What works / what does not

| Item | Status |
|---|---|
| Boot from NAND `0x200000` via `bootm`, banner + `[WEB] ... ready` | ✅ verified on hardware |
| `GET /` → `HTTP/1.1 200 OK`, full page (890 B response) | ✅ verified on hardware (pre-DHCP-off build) |
| `POST /reboot` → exit `net_loop`, hand back to U-Boot `bootcmd` | ✅ verified on hardware |
| DHCP server | ❌ compiled out by default (see below) — guards against LAN pollution |
| `POST /upload`, `/restore`, `/boot-stock`, `/boot-openwrt` NAND actions | ⚠️ present in code, **not yet verified on hardware** |
| Full ZTE recovery UI | ⚠️ page is a 791-byte minimal form (`bootweb/web/web_html.h`) |

> **DHCP off by default.** The upstream web code contains a tiny DHCP server (offers `192.168.0.205`). A stray DHCP server on a live LAN is harmful, so the handler is wrapped in `#ifdef WEB_ENABLE_DHCP_SERVER` and is **not** built unless you pass `-DhcpServer` (PowerShell) / `--dhcp-server` (bash). Keep it off on any shared network.

---

## How it works

1. `bootm` starts the standalone ELF at `0x8f000000` (load = entry = `0x8f000000`, legacy uImage, name `F7615MV30 BootWeb`).
2. `f7615_web_recovery_entry()` reads U-Boot's `gd` (x18) → relocated base `g_base`, then patches `net_process_received_packet` (`g_base + 0x6c790`) in place:
   `ldr x16, #8; br x16` + pointer to `ub_rx_hook_trampoline` → `web_packet_hook`.
3. It calls U-Boot `net_loop(99)` (invalid protocol). U-Boot does its own `net_init`/`eth_init` and pumps `eth_rx`; every received frame lands in `web_packet_hook` → the small TCP/IP stack (`bootweb/web/web_net.c`, derived from the SR7410 web recovery code) answers ARP / ICMP echo / TCP port 80.
4. `net_loop()` is not an infinite loop on this U-Boot build — when `eth_rx` reports nothing it calls `eth_init()` and returns. The entry loop simply re-enters `net_loop()` forever until `POST /reboot` sets `net_state = NETLOOP_SUCCESS`.
5. A 30 s hardware watchdog (`WDT0`, `0x14f09000`) is armed; every received frame feeds it. If the CPU wedges (no RX), the SoC self-resets into the recovery console again — no power cycle needed. The watchdog is stopped before handing control back to U-Boot.

### Why the naive build hung after the first TCP SYN (root cause)

U-Boot arm64 keeps its global data pointer (`gd`) in **x18**. `zig 0.14.1 cc` **ignores** both `-ffixed-x18` and `-mgeneral-regs-only`: it happily allocates x18 as an ordinary register (e.g. `mov x18, xzr` inside `parse_content_length`). As soon as C code clobbered x18, the next call into U-Boot (`puts`, `eth_send`, …) dereferenced a bogus `gd` → data abort → silent hang → watchdog reset.

Fix (`bootweb/start.S`): every call into U-Boot goes through assembly wrappers that reload `x18 = gd` (saved in `_uboot_ctx+96` by the entry stub) before entering U-Boot and restore the caller's x18 on return:

- `ub_call1(fn, a0)`, `ub_call2(fn, a0, a1)` — used for `puts`, `eth_send`, `net_loop`
- `ub_rx_hook_trampoline` — sets `x18 = gd`, calls `web_packet_hook`, restores x18+lr

NEON/FP is trapped by U-Boot as well; zig also ignores `-mgeneral-regs-only`, so `-fno-vectorize -fno-slp-vectorize` stay on and `tools/check_novec.py` is a hard build gate (0 FP/SIMD instructions required).

See `docs/ROOT-CAUSE-x18.md` for the full diagnostic trail.

### Link-speed gotcha (2.5G vs 1G)

The U-Boot Ethernet driver on this board only receives when the RTL8226 ⇄ PC link is **1000M**. If the PC's 2.5G NIC auto-negotiates **2.5 Gbps**, U-Boot's `eth_init` runs to completion but no frame is ever delivered to the hook → watchdog resets every 30 s (boot loop).

Symptom in U-Boot log: `mac 3 link down` (no `phy status changed: 1000M full-duplex`) and no `[WEB] TCP SYN` lines. Fix: temporarily set the test PC's NIC to **1.0 Gbps Full Duplex** (e.g. `Set-NetAdapterAdvancedProperty -Name '<nic>' -RegistryKeyword '*SpeedDuplex' -RegistryValue 6` + `Restart-NetAdapter`), test, then put it back to auto.

---

## Build

Requirements:

- [zig](https://ziglang.org/download/) **0.14.1** (tested; `zig cc` cross-compiles aarch64 freestanding without any other toolchain)
- Python 3 + `capstone` (`pip install capstone`) — used by the NEON gate and x18 audit
- bash (Linux/macOS/WSL) or PowerShell 7 (Windows)

```bash
ZIG=/path/to/zig PYTHON=python3 ./build.sh
# optional, NOT recommended on shared LANs:
./build.sh --dhcp-server
```

```powershell
pwsh -File build.ps1 -Zig C:\zig\zig.exe -Python C:\Python313\python.exe
# pwsh -File build.ps1 -DhcpServer
```

Output: `dist/webprobe.uImage`
(`payload` 11206 B, total 11270 B, dcrc `0x5b856140`, sha256 `3ebe0fbd…aa4b` with the checked-in sources, DHCP off).
Build is deterministic — the same source + zig 0.14.1 reproduces the same sha256.

Sanity checks run during build:

- `tools/check_novec.py dist/webprobe.elf` → must print `0 FP/SIMD instruction(s)`
- `tools/check_x18.py dist/webprobe.elf` → informational listing of x18 uses (C code *does* use x18; only accesses crossing into U-Boot are wrapped)

---

## Flash

Image goes to NAND offset **0x200000** (block 16, 128 KiB block, uImage ≤ 0x40000). **Never flash the DHCP-enabled build on a shared LAN.**

### A. From U-Boot prompt (`=> `)

```
setenv ipaddr 192.168.0.250
setenv serverip 192.168.0.205
tftp 0x8f000000 webprobe.uImage
nand erase 0x200000 0x40000
nand write 0x8f000000 0x200000 0x2c00          # size rounded up to 2 KiB page
nand read 0x90000000 0x200000 0x2c00
cmp.b 0x8f000000 0x90000000 0x2c06
reset
```

### B. From the running Linux (ImmortalWrt) on the device

```sh
wget -q http://192.168.0.205:8000/webprobe.uImage -O /tmp/wp.uImage
sha256sum /tmp/wp.uImage                       # 3ebe0fbd44922fee5e4ac508dce11fe454cff4af83d0f5f7fc19587686f1aa4b
flash_erase /dev/mtd0 0x200000 1
nandwrite -s 0x200000 -p /dev/mtd0 /tmp/wp.uImage
dd if=/dev/mtd0 bs=2048 skip=1024 count=6 2>/dev/null | head -c 11270 | sha256sum
sync
```

Boot chain expected on the device (`bootcmd`):

```
nand read 0x8f000000 0x200000 0x40000; bootm 0x8f000000; ping 192.168.1.100; mtd read kernel 0x88000000; bootm 0x88000000#config-1
```

i.e. every boot enters web recovery first. `POST /reboot` (the page's *Reboot* button) leaves the hook and lets `bootcmd` continue into OpenWrt/Linux. If you want Linux to boot directly, use `/boot-openwrt`/`/boot-stock` from the page (not hardware-verified yet) or flip the env.

---

## HTTP surface (current minimal page)

| Method / path | Behaviour |
|---|---|
| `GET /` | 791 B HTML: upload form (`POST /upload`, multipart field `fw`) + Reboot button |
| `POST /reboot` | `200`, sets `pending_action=REBOOT` → `net_loop` returns → back to U-Boot `bootcmd` |
| `POST /upload`, `POST /restore`, `POST /boot-stock`, `POST /boot-openwrt` | implemented in `web_net.c` / `web_f7615_main.c`; **unverified** |

---

## Repo layout

```
build.sh / build.ps1          reproducible zig build (PowerShell flips / bash)
bootweb/start.S               entry, ub_call1/ub_call2, ub_rx_hook_trampoline, _uboot_ctx
bootweb/bootweb.ld            link at 0x8f000000
bootweb/main.c                bootweb_main → f7615_web_recovery_entry (-DBW_WEB_PROBE)
bootweb/hw.c hw.h ubi_flash.c linked-in BootWeb helpers (not used by webprobe path)
bootweb/web/                  web_f7615_main.c (net hook, WDT, loop), web_net.c (mini TCP/IP),
                              web_recovery.h (geometry/offsets), web_html.h (minimal page)
bootweb/mkimage_standalone.py wraps raw bin into legacy uImage ("F7615MV30 BootWeb")
tools/check_novec.py          hard gate: zero FP/SIMD instructions
tools/check_x18.py            audit print: x18/w18 references
prebuilt/webprobe.uImage      the DHCP-off build of this tree (sha256 in prebuilt/sha256sums.txt)
docs/ROOT-CAUSE-x18.md        why the first attempt hung on TCP SYN + the x18 fix
```

## Related

- `rodso/zte-bootweb-f7615mv30` — original F7615MV30 BootWeb port (v2.0 web console attempt, v2.1 TFTP rescue chain, installer + env tools)
- `rodso/f7615mv30-openwrt` — OpenWrt/ImmortalWrt port for the same device

## License

GPL-2.0 (see `LICENSE`). Portions of the web server/TCP stack follow the SR7410 web-recovery code and ZTE-BootWeb (GPL-2.0).