<#
Schedules run_daily.ps1 once a day as SYSTEM, with endpoint snapshots and the
Windows Firewall update switched on. Run from an elevated PowerShell:

  powershell -ExecutionPolicy Bypass -File .\scripts\install_daily_task.ps1 -StateDir C:\GhostFirewall\state
Remove it:
  powershell -ExecutionPolicy Bypass -File .\scripts\install_daily_task.ps1 -Uninstall
#>
param(
    [string]$StateDir,
    [string]$ConfigPath = "$PSScriptRoot\..\config\example_config.json",
    [string]$LogPath,
    [string]$Time = "13:17",
    [switch]$Uninstall
)

$TaskName = "Ghost Firewall daily"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this from an elevated PowerShell (right-click, Run as administrator)."
    exit 1
}

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Removed scheduled task '$TaskName'. Firewall rules stay until you run apply_windows_firewall.ps1 -Remove."
    exit 0
}

if (-not $StateDir) { Write-Error "-StateDir is required, e.g. C:\GhostFirewall\state"; exit 1 }

# The task runs as SYSTEM, which does not see your PATH. Ask Python where the
# real interpreter lives and store that full path in the task.
$python = $null
try { $python = (& python -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1) } catch { }
if (-not $python -or -not (Test-Path -LiteralPath $python)) {
    Write-Error "Python not found. Install Python 3.10+ from python.org, then run this again."
    exit 1
}
if ($python -like "*\WindowsApps\*") {
    Write-Error "Python from the Microsoft Store cannot run as a background task. Install it from python.org instead."
    exit 1
}

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
$state = (Resolve-Path -LiteralPath $StateDir).Path
$config = (Resolve-Path -LiteralPath $ConfigPath).Path
$runner = (Resolve-Path -LiteralPath "$PSScriptRoot\run_daily.ps1").Path

$arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$runner`" -ConfigPath `"$config`" " +
    "-StateDir `"$state`" -PythonExe `"$python`" -CollectEndpoint -ApplyFirewall"
if ($LogPath) { $arguments += " -LogPath `"$((Resolve-Path -LiteralPath $LogPath).Path)`"" }

$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arguments
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
$taskUser = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
# StartWhenAvailable: if the PC was off at $Time, run as soon as it is back on.
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $taskUser `
    -Settings $settings -Force | Out-Null
Write-Host "Scheduled '$TaskName' daily at $Time as SYSTEM. Output goes to $state"
Write-Host "Run it now to test: Start-ScheduledTask -TaskName '$TaskName'"

# Explicit success code: a script that just ends leaves $LASTEXITCODE unset for the caller.
exit 0
