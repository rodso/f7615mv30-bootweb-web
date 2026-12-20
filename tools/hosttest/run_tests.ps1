param(
    [string]$Zig = "zig",
    [string]$Python = "python"
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$boot = Join-Path $here "..\..\bootweb"
$boot = (Resolve-Path $boot).Path

Write-Host "== build test_flash.exe =="
$args1 = @("cc", "-target", "x86_64-windows-gnu", "-O1", "-std=c11",
    "-I", $boot, "-I", (Join-Path $boot "web"),
    (Join-Path $here "test_flash.c"),
    (Join-Path $boot "web\web_flash_f7615.c"),
    "-o", (Join-Path $here "test_flash.exe"))
& $Zig @args1
if ($LASTEXITCODE -ne 0) { throw "compile test_flash failed" }
& (Join-Path $here "test_flash.exe")
if ($LASTEXITCODE -ne 0) { throw "test_flash failed" }

Write-Host "== build test_net.dll =="
$args2 = @("cc", "-target", "x86_64-windows-gnu", "-O1", "-std=c11", "-shared",
    "-Wl,--export-all-symbols",
    "-I", $boot, "-I", (Join-Path $boot "web"),
    (Join-Path $boot "web\web_net.c"),
    (Join-Path $here "stub_net.c"),
    "-o", (Join-Path $here "test_net.dll"))
& $Zig @args2
if ($LASTEXITCODE -ne 0) { throw "compile test_net failed" }
& $Python (Join-Path $here "test_net.py")
if ($LASTEXITCODE -ne 0) { throw "test_net failed" }
Write-Host "HOST TESTS OK"