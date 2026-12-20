# F7615MV30 Web Recovery (U-Boot net-stack hook edition) — `webprobe`

ZTE F7615MV30 (ZX279133, U-Boot 2021.01) web recovery console that **actually gets a working HTTP server on this board**.

The original bare-metal BootWeb port could not bring up the NIC on ZX279133 (the F7610U switch-register path hangs the bus), so it fell back to TFTP rescue. This edition takes a different route: it rides **U-Boot's own Ethernet stack** (`net_loop` → `eth_init`/`eth_rx` → `net_process_received_packet`) and hooks the receive callback, then serves a minimal HTTP page from the hook.

```
http://192.168.66.1/            (DHCP server ON: offers 192.168.66.100/24)
```

---

## What works / what does not

| Item | Status |
|---|---|
| Normal boot: no button held → returns to `bootcmd` → boots Linux directly | ✅ verified on hardware (2026-12-20) |
| Recovery entry: hold Reset (gpio0.0) or WPS (gpio1.14) low at power-on → Web console; 3 s key window after U-Boot reaches BootWeb (~5 s after power-on) | ✅ 30 ms debounce, prints raw GPIO levels |
| Boot from NAND `0x200000` via `bootm`, banner + `[WEB] ... ready` (recovery mode) | ✅ verified on hardware |
| `GET /` → full Web UI (status, flash, BootWeb update, partition backup, partition restore, reboot) | ✅ built, host-tested (v2.3) |
| `POST /upload` / `POST /api/flash` → validate tar / FIT / SquashFS, flash kernel + UBI, read-back verify | ✅ verified on hardware (2026-12-20); **ZWRT standard layout 16M kernel + 217M UBI** |
| `POST /reboot` / `/api/reboot` → exit `net_loop`, hand back to U-Boot `bootcmd`, boot flashed OpenWrt | ✅ verified on hardware (2026-12-17) |
| `GET /api/info` → JSON (model, version, kernel/UBI status, bad blocks, partition table, last result) | ✅ host-tested |
| `GET /api/backup?mtd=N` → streamed backup of mtd0..mtd7 (good blocks in logical order) | ✅ host-tested |
| `POST /api/restore_mtd?mtd=N` → write back mtd1..mtd6 backup (incl. wlan/usercfg/middle/kernel), read-back CRC verify | ✅ host-tested |
| `POST /api/update_bootweb` → validate uImage, write BootWeb (blocks 16..18), read-back CRC | ✅ host-tested |
| DHCP server | ✅ **ON by default** (`WEB_ENABLE_DHCP_SERVER`): OFFER/ACK/NAK, lease 192.168.66.100/24, router+DNS=192.168.66.1 |
| `/api/rebuild_ubi`, `/api/boot_oem`, `/api/restore_oem_boot`, `/restore`, `/boot-stock`, `/boot-openwrt` | ❌ not applicable — `404` (this board has no OEM partition and no empty-UBI rebuild flow; use firmware flash, partition restore and reboot) |

> **Recovery console network:** dedicated `192.168.66.0/24` with DHCP ON (the old hard-coded bench subnet `192.168.0.250`/`.205` is gone). It only exists while the console is running, so it does not affect the flashed firmware's LAN config. Change `WEB_DEFAULT_SERVER_IP` / `WEB_DEFAULT_CLIENT_IP` in `bootweb/web/web_recovery.h` if needed; build with `NO_DHCP_SERVER` to turn DHCP off.

### Flash layout (ZWRT standard, 8 MTD partitions)

| MTD | Partition | Offset / size | NAND blocks | Web write access |
|---|---|---|---|---|
| 0 | u-boot | `0x0000000` / 3 MiB | 0..23 | blocks 0..15,19 never; 16..18 only `update_bootweb` |
| 1 | others | `0x0300000` / 2 MiB | 24..39 | only `restore_mtd` |
| 2 | parameter-tags | `0x0500000` / 2 MiB | 40..55 | only `restore_mtd` |
| 3 | wlan | `0x0700000` / 2 MiB | 56..71 | only `restore_mtd` |
| 4 | usercfg | `0x0900000` / 8 MiB | 72..135 | only `restore_mtd` |
| 5 | middle | `0x1100000` / 6 MiB | 136..183 | only `restore_mtd` |
| 6 | kernel | `0x1700000` / 16 MiB | 184..311 | firmware flash / restore |
| 7 | ubi | `0x2700000` / 217 MiB | 312..2047 | firmware flash |

### ⚠️ WiFi calibration partitions — read this before flashing Linux

MT7916 WiFi on F7615MV30 needs a per-unit **4 KiB EEPROM calibration** image. It is **not** shipped in any firmware; `zte-wlan-caldata` extracts it at boot from the factory `wlan` (mtd3, `0x700000`) or `usercfg` (mtd4, `0x900000`) JFFS2 partitions and hands it to `kmod-mt7915e` via `/lib/firmware/mediatek/mt7916_eeprom.bin`.

- The old 5-partition layout (`kernel@0x700000`, `ubi@0x1700000`) put the Linux kernel FIT **on top of the factory `wlan`/`usercfg` calibration area**. Flashing a ZWRT/OpenWrt FIT into `0x700000` destroys the calibration data: the WiFi driver is still present in the firmware, but the radio never probes and there is **no wlan0/wlan1 / no WiFi**.
- Before the first Linux flash, switch U-Boot to the 8-partition layout above (this BootWeb + `mtdparts`) so the kernel goes to `0x1700000` and UBI to `0x2700000`, and use **分区备份** (`GET /api/backup?mtd=1..5`) to save `others`/`parameter tags`/`wlan`/`usercfg`/`middle` first.
- If the calibration partitions were already overwritten, restore the stock backups through **分区还原** (`POST /api/restore_mtd`): `wlan` ← `stock-wlan.bin` (mtd3, 2 MiB), `usercfg` ← `stock-usercfg.bin` (mtd4, 8 MiB), optionally `middle` ← `stock-middle.bin` (mtd5, 6 MiB), then reboot. On the next boot `zte-wlan-caldata` finds the EEPROM again and both radios (`phy0-ap0` 2.4G + `phy1-ap0` 5G) come up.

### Web flashing (v2.4)

Upload an OpenWrt/ZWRT `squashfs-sysupgrade.bin` (tar containing `/kernel` FIT and `/root` SquashFS). The flasher:

- unwraps multipart/form-data and locates the ustar archive in the first 8 KiB of the POST body;
- validates `/kernel` (FDT magic `0xd00dfeed`, size ≤ 16 MiB) and `/root` (`hsqs`, PEB count fits the 217 MiB UBI partition);
- writes the kernel FIT to raw `mtd6` (blocks 184..311 @ `0x1700000`, skipping bad blocks) and builds a minimal UBI image on `mtd7` (blocks 312..2047 @ `0x2700000`: two layout-volume PEBs + rootfs volume + autoresize `rootfs_data`, clean EC headers on all remaining good blocks);
- reads back FIT magic, `UBI#`/`UBI!`, and rootfs `hsqs` to verify;
- stops the watchdog during erase/write and after flashing, so the result page stays reachable until Reboot.

NAND blocks 0..15 and 19 (U-Boot proper, bootenv/state) are always refused to web writes. Blocks 16..18 (`0x200000`, 384 KiB) hold BootWeb and are only writable through the validated `/api/update_bootweb` path; mtd1..mtd5 (`others`/`parameter-tags`/`wlan`/`usercfg`/`middle`) are writable only through `/api/restore_mtd` (which unlocks them around the write and locks them again).

### Feature parity with ZTE-BootWeb (v2.3)

The official ZTE-BootWeb (`eth_httpd.c` + `webui.h`) exposes `/`, `/api/info`, `/api/backup?mtd=N`, `/api/rebuild_ubi`, `/api/reboot`, `/api/flash`, `/api/update_bootweb` (and its page also links `/api/restore_mtd?mtd=N`, `/api/boot_oem`, `/api/restore_oem_boot`, which upstream never implemented). This tree implements everything that has a meaning on F7615MV30:

| Official feature | Implementation here |
|---|---|
| Status page | `GET /` serves a 9 KB offline page (no external assets): device/version/firmware/UBI/bad-block stats, last operation result, upload progress bars, partition list built from `/api/info` |
| `/api/info` | JSON: `model`, `version`, `result` (1/0/-1), `status` (last operation message), `kernel_ok`, `ubi_ok`, `fw_bytes`, `bad_blocks`, `parts[]` (`idx`, `name`, `offset`, `size`, `good`, `bkp_size`) |
| `/api/backup?mtd=N` | Streamed download (`Content-Disposition: attachment; filename="mtdN_name.bin"`), mtd0..mtd7, good blocks only in logical order (bad blocks skipped, same semantics as the official one); the 217 MiB UBI partition streams block-by-block through a 128 KiB cache; watchdog extended to 60 s while downloading |
| `/api/flash` (+ legacy `/upload`) | sysupgrade tar → kernel FIT (mtd6, `0x1700000`) + synthetic UBI (mtd7, `0x2700000`), with optional multipart/form-data wrapper stripped |
| `/api/restore_mtd?mtd=N` | Restore mtd1..mtd6 (others/parameter-tags/wlan/usercfg/middle/kernel) from a raw backup (1 byte .. partition size). Short images leave the remaining blocks erased (0xff). Read-back CRC32 over the written region. **mtd0 is refused** (protected: U-Boot/BootWeb/bootenv); **mtd7 is refused** because 217 MiB exceeds the 80 MiB upload buffer — reflash firmware instead |
| `/api/update_bootweb` | Validates a legacy ARM64 standalone uImage (magic, arch=22, type=1, comp=0, size 1 KiB..256 KiB, header + data CRC32), writes blocks 16..18 (`0x200000`), erases block 17 so a shorter image leaves no stale tail, reads back and compares data CRC32. Takes effect on reboot |
| `/api/reboot` (+ legacy `/reboot`) | Exits `net_loop` only after the HTTP response has been ACKed/closed, returns to `bootcmd` |
| `/api/rebuild_ubi`, `/api/boot_oem`, `/api/restore_oem_boot` | Not applicable: no OEM partition and no empty-UBI rebuild flow on this board |

Write protection in `hw.c is_writable_block`:

| NAND blocks | Region | Web write access |
|---|---|---|
| 0..15, 19 | U-Boot proper, bootenv/state | never |
| 16..18 | BootWeb uImage (`0x200000`, 384 KiB) | only `web_bootweb_update` (validated uImage) |
| 24..55 (mtd1..mtd2) | others, parameter-tags | only `web_restore_mtd` (unlocked during the write) |
| 56..183 (mtd3..mtd5) | wlan, usercfg, middle | only `web_restore_mtd` (unlocked during the write) |
| 184..311 (mtd6) | kernel | flash / restore |
| 312..2047 (mtd7) | UBI | flash |

The upload buffer at `0x90000000` is 80 MiB; `POST` bodies exceeding either that or the target limit (256 KiB + header for BootWeb, partition size + header for restore) get `413`, and `Content-Length: 0` gets `413`.

---

## How it works

1. `bootm` starts the standalone ELF at `0x8f000000` (load = entry = `0x8f000000`, legacy uImage, name `F7615MV30 BootWeb`).
2. `f7615_web_recovery_entry()` initializes the timer/GPIO and prints the raw button state (`[WEB] btn check: Reset=.. WPS=..`). **Default is normal boot**: it polls Reset (`gpio0.0`) / WPS (`gpio1.14`) for a **3 s window** (30 ms debounce) so a press right at power-on is not missed while U-Boot takes ~5 s to reach BootWeb; if no button is held it returns `0` so U-Boot `bootcmd` continues straight to the kernel. Keeping either button low during that window enters the recovery console.
3. In recovery mode, it reads U-Boot's `gd` (x18) → relocated base `g_base`, then patches `net_process_received_packet` (`g_base + 0x6c790`) in place:
   `ldr x16, #8; br x16` + pointer to `ub_rx_hook_trampoline` → `web_packet_hook`.
4. It calls U-Boot `net_loop(99)` (invalid protocol). U-Boot does its own `net_init`/`eth_init` and pumps `eth_rx`; every received frame lands in `web_packet_hook` → the small TCP/IP stack (`bootweb/web/web_net.c`, derived from the SR7410 web recovery code) answers ARP / ICMP echo / TCP port 80.
5. `net_loop()` is not an infinite loop on this U-Boot build — when `eth_rx` reports nothing it calls `eth_init()` and returns. The recovery loop simply re-enters `net_loop()` until `POST /reboot` sets `net_state = NETLOOP_SUCCESS`.
6. A 30 s hardware watchdog (`WDT0`, `0x14f09000`) is armed in recovery mode; every received frame feeds it. If the CPU wedges (no RX), the SoC self-resets into U-Boot again — no power cycle needed. The watchdog is stopped before handing control back to U-Boot and stays off after a firmware flash.
7. `POST /reboot` returns from the standalone entry. U-Boot calls a standalone image entry twice (`FAKE_GO` then `GO`) and **re-copies the uImage payload between calls**, so a flag in `.data` is reset. The "already returned" flag is therefore kept in DDR scratch `0x8df00100` (outside the image): the second call sees `BWON`, clears it and returns `0`, letting `bootcmd` continue to the kernel FIT. Verified on hardware: after Reboot the device boots the flashed OpenWrt, and normal power-on with no button now boots Linux directly with the same mechanism.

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
# DHCP server is compiled in by default (pass --no-dhcp-server to omit)
```

```powershell
pwsh -File build.ps1 -Zig C:\zig\zig.exe -Python C:\Python313\python.exe
# pwsh -File build.ps1 -Zig C:\zig\zig.exe -Python C:\Python313\python.exe -DhcpServer   # same: DHCP is default
```

Output: `dist/webprobe.uImage`
(`payload` 50760 B, total 50824 B, dcrc `0x5207fade`, sha256 `272a206e97a5092c9d1a8e63c4821d852832e3bfd4d417c0198f84dfbe9790a0` with the checked-in sources, DHCP on, ZWRT 8-part layout).
Build is deterministic — the same source + zig 0.14.1 reproduces the same sha256.

Sanity checks run during build:

- `tools/check_novec.py dist/webprobe.elf` → must print `0 FP/SIMD instruction(s)`
- `tools/check_x18.py dist/webprobe.elf` → informational listing of x18 uses (C code *does* use x18; only accesses crossing into U-Boot are wrapped)

Host-side regression tests (no hardware): see `tools/hosttest/README.md`

```powershell
pwsh -File tools/hosttest/run_tests.ps1 -Zig C:\zig\zig.exe -Python C:\Python313\python.exe
```

---

## Flash

Image goes to NAND offset **0x200000** (block 16, 128 KiB block, uImage ≤ 0x40000). **Never flash the DHCP-enabled build on a shared LAN.**

### A. From U-Boot prompt (`=> `)

```
setenv ipaddr 192.168.0.250
setenv serverip 192.168.0.205
tftp 0x8f000000 webprobe.uImage
nand erase 0x200000 0x60000
nand write 0x8f000000 0x200000 0xc800          # 51200 B = 25 pages, page-aligned >= 50824
nand read 0x90000000 0x200000 0xc800
cmp.b 0x8f000000 0x90000000 0xc688             # 50824 exact bytes
reset
```

### B. From the running Linux (ImmortalWrt) on the device

```sh
wget -q http://192.168.0.205:8000/webprobe.uImage -O /tmp/wp.uImage
sha256sum /tmp/wp.uImage                       # 272a206e97a5092c9d1a8e63c4821d852832e3bfd4d417c0198f84dfbe9790a0
flash_erase /dev/mtd0 0x200000 3
nandwrite -s 0x200000 -p /dev/mtd0 /tmp/wp.uImage
dd if=/dev/mtd0 bs=2048 skip=1024 count=25 2>/dev/null | head -c 50824 | sha256sum
sync
```

> If your U-Boot still has the old 5-partition env, update it before booting any Linux firmware (see the WiFi calibration warning above):
>
> ```
> setenv mtdparts 'mtdparts=spi-nand0:256m@0x0(whole flash),3m@0x0(u-boot),2m@0x300000(others),2m@0x500000(parameter tags),2m@0x700000(wlan),8m@0x900000(usercfg),6m@0x1100000(middle),16m@0x1700000(kernel),217m@0x2700000(ubi)'
> saveenv
> ```

Or from the Web recovery page itself: **更新 BootWeb** → upload `webprobe.uImage` (`POST /api/update_bootweb`), then click **重启设备**.

Boot chain expected on the device (`bootcmd`):

```
nand read 0x8f000000 0x200000 0x40000; bootm 0x8f000000; ping 192.168.1.100; mtd read kernel 0x88000000; bootm 0x88000000#config-1
```

`bootcmd` still invokes BootWeb first, but **normal power-on now returns immediately** (no button held) and continues straight to the kernel — no `Reboot` click needed. Hold **Reset** or **WPS** during power-on to enter the Web recovery console; there, `POST /reboot` exits the hook and continues the same `bootcmd` chain into OpenWrt/Linux. `bootcmd` itself does not need to change, but the U-Boot env **must** use the 8-partition `mtdparts` above (older 5-partition env points `kernel` at `0x700000` and will both boot the wrong region and put firmware on top of the factory WiFi calibration partitions). If you prefer BootWeb to be completely absent from the normal path, remove `bootm 0x8f000000` from `bootcmd` and invoke it only from a recovery branch.

---

## HTTP surface

| Method / path | Behaviour |
|---|---|
| `GET /` | Web UI: stats (`/api/info`), firmware flash, BootWeb update, partition backup list, partition restore (mtd1..mtd6), reboot |
| `GET /api/info` | JSON status/partition info (see parity table) |
| `GET /api/backup?mtd=N` | Streamed raw backup of partition `N` (0..7), bad blocks skipped. Missing/invalid `mtd` → `400` |
| `POST /upload` or `POST /api/flash` | Validates sysupgrade tar (FIT kernel + SquashFS root), sets flash action, replies `200`; erase/write runs in the main loop (~1–2 min) and the result is reported by the next `/api/info` (page refreshes after the request) |
| `POST /api/update_bootweb` | Validates uImage, replies `200`, writes BootWeb to blocks 16..18 with read-back CRC; invalid image → `400` |
| `POST /api/restore_mtd?mtd=N` | Validates range (mtd1..mtd6) and length, replies `200`, writes partition with read-back CRC; mtd0/mtd7/empty/oversize → `400` |
| `POST /reboot` or `POST /api/reboot` | `200` then exits `net_loop` and returns to U-Boot `bootcmd` |
| `POST /restore`, `/boot-stock`, `/boot-openwrt`, `/api/rebuild_ubi`, unknown paths | `404 Not Found` |

---

## Repo layout

```
build.sh / build.ps1          reproducible zig build (PowerShell flips / bash)
bootweb/start.S               entry, ub_call1/ub_call2, ub_rx_hook_trampoline, _uboot_ctx
bootweb/bootweb.ld            link at 0x8f000000
bootweb/main.c                bootweb_main → f7615_web_recovery_entry (-DBW_WEB_PROBE)
bootweb/hw.c hw.h             NAND / timer / GPIO helpers used by the web flasher
bootweb/web/                  web_f7615_main.c (net hook, WDT, loop), web_net.c (mini TCP/IP + HTTP router),
                              web_flash_f7615.c (flash / backup / restore / BootWeb update / info engine),
                              web_recovery.h (geometry/offsets/run-state), web_html.h (offline Web UI)
bootweb/mkimage_standalone.py wraps raw bin into legacy uImage ("F7615MV30 BootWeb")
tools/check_novec.py          hard gate: zero FP/SIMD instructions
tools/check_x18.py            audit print: x18/w18 references
tools/hosttest/               host-side tests: flash engine (virtual NAND) + HTTP/TCP protocol suite
prebuilt/webprobe.uImage      the DHCP-on default build of this tree (sha256 in prebuilt/sha256sums.txt)
docs/ROOT-CAUSE-x18.md        why the first attempt hung on TCP SYN + the x18 fix
```

## Related

- `rodso/zte-bootweb-f7615mv30` — original F7615MV30 BootWeb port (v2.0 web console attempt, v2.1 TFTP rescue chain, installer + env tools)
- `rodso/f7615mv30-openwrt` — OpenWrt/ImmortalWrt port for the same device

## License

GPL-2.0 (see `LICENSE`). Portions of the web server/TCP stack follow the SR7410 web-recovery code and ZTE-BootWeb (GPL-2.0).