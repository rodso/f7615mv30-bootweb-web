# Host-side tests (no hardware needed)

Two self-contained suites that compile the BootWeb sources for Windows with `zig cc`
against fakes, so the flash/backup/restore engine and the HTTP/TCP protocol layer can be
verified on a PC before touching the router.

| Suite | Sources | What it covers |
|---|---|---|
| `test_flash.exe` | `test_flash.c` + `bootweb/web/web_flash_f7615.c` | Virtual 256 MiB NAND: `/api/info` JSON, good-block map skipping bad blocks, streaming backup read across block boundaries, write-protect rules (blocks 0..15 / 19 locked, 16..18 BootWeb, mtd1/mtd2 unlock), uImage validation rejects, BootWeb self-update (write + read-back CRC, erase of blocks 16..18, neighbours untouched), mtd1/2/3 restore (full and partial with 0xff tail), rejects for mtd0/mtd4/oversize/empty, garbage sysupgrade reject |
| `test_net.py` | `stub_net.c` + `bootweb/web/web_net.c` → `test_net.dll` | HTTP routes (`/`, `/api/info`, `/api/backup?mtd=N`, `/api/flash`, `/upload`, `/api/update_bootweb`, `/api/restore_mtd?mtd=N`, `/api/reboot`), 200 KB windowed backup download, lost-ACK retransmit, 404/413/400, multipart stripping, stray-SYN guard during upload/backup, initial TX window (2 segments, 2720 B) |

## Run (PowerShell 7, Windows)

```powershell
pwsh -File tools/hosttest/run_tests.ps1 -Zig C:\zig\zig.exe -Python C:\Python313\python.exe
```

Both suites print `RESULT: ALL PASSED` on success.

## Run on Linux/macOS

The suites are Windows-targeted (`-target x86_64-windows-gnu`, Python `ctypes.WinDLL`-free
loading of a `.dll`). On Linux adjust the two compile commands in `run_tests.ps1`:
drop `-target x86_64-windows-gnu` / `-Wl,--export-all-symbols` and output `test_net.so`
(update the filename in `test_net.py`).