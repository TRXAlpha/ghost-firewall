<#
Daily run: refresh threat feeds, analyze, write report + blocklists into $StateDir.

  -LogPath          Pi-hole/dnsmasq log. Optional: without one, the domain
                    analysis is skipped and everything else still runs.
  -CollectEndpoint  Take an endpoint snapshot first. The first snapshot is kept
                    as the baseline that later ones are compared against.
  -ApplyFirewall    Load ip_blocklist.txt into Windows Firewall (needs admin).
  -PythonExe        Full path to python.exe (the scheduled task sets this).
#>
param(
    [string]$LogPath,
    [Parameter(Mandatory = $true)][string]$ConfigPath,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [string]$PythonExe = "python",
    [switch]$AutoBlock,
    [switch]$CollectEndpoint,
    [switch]$ApplyFirewall
)

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

$cli = @(
    "$PSScriptRoot\..\src\ai_firewall\cli.py",
    "--config", $ConfigPath,
    "--state-dir", $StateDir,
    "--update-intel"
)
if ($LogPath) { $cli += @("--log", $LogPath) }
if ($AutoBlock) { $cli += "--auto-block" }

if ($CollectEndpoint) {
    $snapshot = Join-Path $StateDir "endpoint_snapshot.json"
    $baseline = Join-Path $StateDir "endpoint_baseline.json"
    & "$PSScriptRoot\collect_endpoint.ps1" -OutPath $snapshot
    if (-not (Test-Path -LiteralPath $baseline)) {
        # Delete endpoint_baseline.json to re-baseline after installing software.
        Copy-Item -LiteralPath $snapshot -Destination $baseline
    }
    $cli += @("--endpoint", $snapshot, "--endpoint-baseline", $baseline)
}

& $PythonExe @cli
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($ApplyFirewall) {
    & "$PSScriptRoot\apply_windows_firewall.ps1" -BlocklistPath (Join-Path $StateDir "ip_blocklist.txt")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# Explicit success code: a script that just ends leaves $LASTEXITCODE unset for the caller.
exit 0
