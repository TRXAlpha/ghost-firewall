<#
Loads ip_blocklist.txt (plain format) into Windows Firewall as block rules.

Run from an elevated PowerShell:
  powershell -ExecutionPolicy Bypass -File .\scripts\apply_windows_firewall.ps1 -BlocklistPath C:\path\state\ip_blocklist.txt
Undo:
  powershell -ExecutionPolicy Bypass -File .\scripts\apply_windows_firewall.ps1 -Remove

Each run replaces every rule in the "Ghost Firewall" group, so the firewall
always matches the current list. Rules hold at most $ChunkSize addresses each.
#>
param(
    [string]$BlocklistPath,
    [switch]$Remove,
    [int]$ChunkSize = 1000
)

$Group = "Ghost Firewall"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this from an elevated PowerShell (right-click, Run as administrator)."
    exit 1
}

function Remove-GhostRules {
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

if ($Remove) {
    Remove-GhostRules
    Write-Host "Removed all '$Group' firewall rules."
    exit 0
}

if (-not $BlocklistPath -or -not (Test-Path -LiteralPath $BlocklistPath)) {
    Write-Error "Blocklist not found: '$BlocklistPath'. Run the analyzer first."
    exit 1
}

# Validate every entry BEFORE touching the firewall, so a bad file never
# leaves the machine with the old rules deleted and nothing in their place.
$addresses = @()
$lineNumber = 0
foreach ($line in Get-Content -LiteralPath $BlocklistPath) {
    $lineNumber++
    $entry = $line.Trim()
    if (-not $entry -or $entry.StartsWith("#")) { continue }
    $parts = $entry.Split("/")
    $ip = $null
    $prefixOk = ($parts.Count -eq 1) -or ($parts.Count -eq 2 -and $parts[1] -match '^\d{1,3}$')
    if ($parts.Count -gt 2 -or -not $prefixOk -or -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ip)) {
        Write-Error "Line $lineNumber is not an IP or CIDR: '$entry'. Generate the list with --ip-blocklist-format plain."
        exit 1
    }
    $addresses += $entry
}

Remove-GhostRules
if ($addresses.Count -eq 0) {
    Write-Host "Blocklist is empty. No '$Group' rules are active."
    exit 0
}

$ruleCount = 0
for ($i = 0; $i -lt $addresses.Count; $i += $ChunkSize) {
    $last = [Math]::Min($i + $ChunkSize, $addresses.Count) - 1
    $chunk = @($addresses[$i..$last])
    $n = [int][Math]::Floor($i / $ChunkSize) + 1
    foreach ($direction in @("Outbound", "Inbound")) {
        New-NetFirewallRule -DisplayName "$Group $direction $n" -Group $Group `
            -Direction $direction -Action Block -Profile Any -RemoteAddress $chunk | Out-Null
        $ruleCount++
    }
}
Write-Host "Blocked $($addresses.Count) networks with $ruleCount firewall rules (group '$Group')."

# Enabled is a three-state value (True/False/NotConfigured), not a boolean.
$off = @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -eq "False" } | ForEach-Object { $_.Name })
if ($off.Count -gt 0) {
    Write-Warning "Windows Firewall is OFF for profile(s): $($off -join ', '). The rules do nothing there until it is turned on."
}

# Explicit success code: a script that just ends leaves $LASTEXITCODE unset for the caller.
exit 0
