<#
Turns on protections Windows already has but leaves off or unconfigured.
Nothing here is new software. Run from an elevated PowerShell:

  powershell -ExecutionPolicy Bypass -File .\scripts\harden_windows.ps1 -SetDns

  -SetDns                  Point network adapters at Quad9 (9.9.9.9), a free DNS
                           service that refuses to resolve known malware and
                           phishing domains, and enable encrypted DNS where
                           Windows supports it (Windows 11).
  -ControlledFolderAccess  Ransomware protection for Documents, Pictures, etc.
                           Off by default here because it also blocks some
                           legitimate apps until you allow them.
  -UndoDns                 Put DNS back to automatic (whatever the router gives).

Always applied: Defender network protection (blocks connections to known
malicious sites from any app) and potentially-unwanted-app blocking.
#>
param(
    [switch]$SetDns,
    [switch]$ControlledFolderAccess,
    [switch]$UndoDns
)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this from an elevated PowerShell (right-click, Run as administrator)."
    exit 1
}

$QuadV4 = @("9.9.9.9", "149.112.112.112")
$QuadV6 = @("2620:fe::fe", "2620:fe::9")
$DohTemplate = "https://dns.quad9.net/dns-query"
$adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" })

if ($UndoDns) {
    foreach ($a in $adapters) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses }
    Clear-DnsClientCache
    Write-Host "DNS reset to automatic on: $(($adapters | ForEach-Object { $_.Name }) -join ', ')"
    exit 0
}

# --- Microsoft Defender -------------------------------------------------
try {
    Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop
    Set-MpPreference -PUAProtection Enabled -ErrorAction Stop
    if ($ControlledFolderAccess) {
        Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction Stop
    }
} catch {
    Write-Warning "Could not change Defender settings: $($_.Exception.Message)"
    Write-Warning "Another antivirus may be active, or Tamper Protection / policy blocks the change."
}

# Report what actually stuck, rather than trusting the commands above.
$pref = Get-MpPreference -ErrorAction SilentlyContinue
if ($pref) {
    $state = @{ 0 = "off"; 1 = "ON"; 2 = "audit only" }
    Write-Host "Defender network protection:    $($state[[int]$pref.EnableNetworkProtection])"
    Write-Host "Defender unwanted-app blocking: $($state[[int]$pref.PUAProtection])"
    Write-Host "Controlled folder access:       $($state[[int]$pref.EnableControlledFolderAccess])"
}

# --- DNS ----------------------------------------------------------------
if ($SetDns) {
    if ($adapters.Count -eq 0) {
        Write-Warning "No connected network adapter found. DNS not changed."
    }
    foreach ($a in $adapters) {
        $servers = @($QuadV4)
        # Only add IPv6 resolvers when the adapter has a public IPv6 address
        # (2000::/3). Otherwise Windows could try them and fail (Quad9's own
        # guide warns about this).
        $v6 = Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -match '^[23][0-9a-fA-F]{0,3}:' }
        if ($v6) { $servers += $QuadV6 }
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $servers
        Write-Host "DNS on '$($a.Name)': $($servers -join ', ')"
    }

    if (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {
        foreach ($ip in ($QuadV4 + $QuadV6)) {
            $known = Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue
            # Fallback stays on: if encrypted DNS fails, queries still go to
            # Quad9 (still filtered), just unencrypted, instead of failing.
            if ($known) {
                Set-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $DohTemplate -AllowFallbackToUdp $true -AutoUpgrade $true | Out-Null
            } else {
                Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $DohTemplate -AllowFallbackToUdp $true -AutoUpgrade $true | Out-Null
            }
        }
        Write-Host "Encrypted DNS (DoH) template set for Quad9."
    } else {
        Write-Host "This Windows version has no built-in encrypted DNS. Quad9 filtering still applies."
    }
    Clear-DnsClientCache
    Write-Host "Check it: open https://on.quad9.net in a browser. It should say you are using Quad9."
}

# Explicit success code: a script that just ends leaves $LASTEXITCODE unset for the caller.
exit 0
