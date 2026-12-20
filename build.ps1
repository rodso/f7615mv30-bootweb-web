#requires -Version 7
<#
  Build webprobe (F7615MV30 Web Recovery, U-Boot net-stack hook flavour).

  Requirements:
    - zig 0.14.1 (tested)          https://ziglang.org/download/   -> set ZIG env or -Zig
    - python 3 with `capstone`     pip install capstone            -> set PYTHON env or -Python

  Usage:
    pwsh -File build.ps1
    pwsh -File build.ps1 -Zig C:\zig\zig.exe -Python C:\Python313\python.exe
    pwsh -File build.ps1 -Zig C:\zig\zig.exe -Python C:\Python313\python.exe -NoDhcp   # DHCP server OFF
  DHCP server is ON by default (WEB_ENABLE_DHCP_SERVER in web_recovery.h).
#>
param(
    [string]$Zig = $env:ZIG,
    [string]$Python = $env:PYTHON,
    [switch]$DhcpServer,
    [switch]$NoDhcp
)
$ErrorActionPreference = "Stop"
if (-not $Zig)    { $Zig = "zig" }
if (-not $Python) { $Python = "python" }

$root = Join-Path $PSScriptRoot "bootweb"
$out  = Join-Path $PSScriptRoot "dist"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$elf = Join-Path $out "webprobe.elf"
$bin = Join-Path $out "webprobe.bin"
$ui  = Join-Path $out "webprobe.uImage"

# -target aarch64-freestanding-none: no libc, bare-metal ELF, load/entry 0x8f000000.
# NOTE: zig 0.14.1 ignores -mgeneral-regs-only and -ffixed-x18.
#  * NEON : guard with -fno-vectorize -fno-slp-vectorize + check_novec.py hard gate.
#  * x18  : zig uses x18 as a normal register, but U-Boot keeps gd in x18.
#           Every call into U-Boot goes through ub_call1/ub_call2 and the RX hook
#           goes through ub_rx_hook_trampoline (both in bootweb/start.S), which
#           restore x18=gd on entry and saved x18 on exit.
$flags = @("cc","-target","aarch64-freestanding-none","-std=c11","-Os","-ffreestanding",
  "-fno-builtin","-fno-stack-protector","-fno-pic","-fno-pie","-mstrict-align",
  "-mgeneral-regs-only","-fno-vectorize","-fno-slp-vectorize","-ffixed-x18",
  "-Wall","-Wextra","-nostdlib","-static",
  "-DBW_WEB_PROBE",
  "-T", (Join-Path $root "bootweb.ld"),
  (Join-Path $root "start.S"), (Join-Path $root "main.c"),
  (Join-Path $root "hw.c"), (Join-Path $root "ubi_flash.c"),
  (Join-Path $root "web\web_f7615_main.c"), (Join-Path $root "web\web_net.c"),
  (Join-Path $root "web\web_flash_f7615.c"),
  "-o", $elf)
if ($NoDhcp) { $flags += "-DNO_DHCP_SERVER" }

Write-Output "Compiling $elf with zig ..."
& $Zig @flags
if ($LASTEXITCODE -ne 0) { throw "compile failed" }

& $Zig objcopy --output-target binary $elf $bin
if ($LASTEXITCODE -ne 0) { throw "objcopy failed" }

# Hard gate: no NEON/FP instruction may exist anywhere in the image (U-Boot traps FP/SIMD).
& $Python (Join-Path $PSScriptRoot "tools\check_novec.py") $elf
if ($LASTEXITCODE -ne 0) { throw "NEON/FP instructions found - refusing to build image" }

& $Python (Join-Path $root "mkimage_standalone.py") $bin $ui "0x8f000000"
if ($LASTEXITCODE -ne 0) { throw "mkimage failed" }

$h = (Get-FileHash $ui -Algorithm SHA256).Hash.ToLower()
Write-Output ("DONE: {0} ({1} bytes)  sha256={2}" -f $ui, (Get-Item $ui).Length, $h)