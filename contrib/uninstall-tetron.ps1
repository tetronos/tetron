# Uninstalls tetron from Windows 10 or 11 (PACKAGING-021).
#
# Run from an elevated PowerShell ("Run as administrator"):
#   irm https://tetronos.github.io/tetron/uninstall.ps1 | iex
#
# It removes the tray icon and web dashboard (if installed) and the tetron
# service and program, each with the program's own `uninstall`. It then asks
# whether to delete this computer's identity and settings; Enter keeps them.

$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this from an elevated PowerShell (right-click, Run as administrator)."
}

# Add-ons first, the core service last.
$programs = @(
    "$env:LOCALAPPDATA\Programs\tetron-systray\tetron-systray.exe",
    "$env:LOCALAPPDATA\Programs\tetron-webui\tetron-webui.exe",
    "$env:ProgramFiles\tetron\tetron.exe"
)
$found = $programs | Where-Object { Test-Path $_ }
if (-not $found) { Write-Host "tetron is not installed." }

$failed = $false
foreach ($exe in $found) {
    # An add-on cannot delete the folder it runs from, so run a copy.
    $copy = Join-Path ([System.IO.Path]::GetTempPath()) ("uninstall-" + (Split-Path $exe -Leaf))
    if ($exe -like "*\Programs\*") { Copy-Item $exe $copy -Force } else { $copy = $exe }
    & $copy uninstall
    if ($LASTEXITCODE -ne 0) { $failed = $true; Write-Host "FAILED: $exe uninstall" }
    if ($copy -ne $exe) { Remove-Item $copy -Force -ErrorAction SilentlyContinue }
}
if ($failed) { throw "tetron was not completely uninstalled; see the messages above." }

$data = "$env:ProgramData\tetron"
if (Test-Path $data) {
    $reply = Read-Host "Also delete this computer's tetron identity and settings? This cannot be undone. [y/N]"
    if ($reply -match '^[Yy]$') {
        Remove-Item $data -Recurse -Force
        Write-Host "identity and settings deleted."
    } else {
        Write-Host "kept $data (installing again restores this computer's networks)."
    }
}
Write-Host "tetron is uninstalled."
