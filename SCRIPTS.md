# Scripts

Utility scripts for daily operations.

Run any of these with `powershell -ExecutionPolicy Bypass -File <script> ...`. Scripts that change Windows settings need an elevated (administrator) PowerShell. The Windows CI job runs the firewall, scheduler and collector scripts on a real Windows machine; `harden_windows.ps1` is only syntax-checked there, because it changes Defender and DNS.

## `scripts/run_daily.ps1`
Refreshes domain and IP threat feeds, runs the analysis, and writes the report, state, `blocklist.txt` and `ip_blocklist.txt` into one folder.

- `-LogPath`: Pi-hole log; optional.
- `-CollectEndpoint`: take an endpoint snapshot first; the first one becomes the baseline.
- `-ApplyFirewall`: load `ip_blocklist.txt` into Windows Firewall (admin).
- `-AutoBlock`: blocklist high-scoring DNS anomalies without review.

```powershell
.\scripts\run_daily.ps1 -ConfigPath .\config\example_config.json -StateDir C:\GhostFirewall\state -CollectEndpoint -ApplyFirewall
```

## `scripts/install_daily_task.ps1`
Schedules `run_daily.ps1 -CollectEndpoint -ApplyFirewall` once a day as SYSTEM. `-Uninstall` removes the task (firewall rules stay until removed separately).

```powershell
.\scripts\install_daily_task.ps1 -StateDir C:\GhostFirewall\state
```

## `scripts/apply_windows_firewall.ps1`
Replaces all rules in the "Ghost Firewall" group with inbound and outbound block rules for `ip_blocklist.txt` (plain format), 1,000 addresses per rule. The file is validated before any rule is touched. `-Remove` deletes the rules.

## `scripts/harden_windows.ps1`
Turns on Defender network protection and unwanted-app blocking, and reports what took effect. `-SetDns` switches to Quad9 malware-blocking DNS (encrypted on Windows 11), `-ControlledFolderAccess` adds ransomware folder protection, `-UndoDns` reverts DNS. See `HARDENING.md`.

## `scripts/collect_endpoint.ps1`
Collects endpoint snapshot data from Windows.

Usage:

```powershell
.\scripts\collect_endpoint.ps1 -OutPath C:\path\endpoint_snapshot.json -SinceHours 24
```

Notes:
- Security log access may require Administrator privileges.
- If event logs are empty, run PowerShell as Administrator.

## `scripts/generate_feedback.py`
Creates a feedback template from an existing report.

Usage:

```bash
python scripts/generate_feedback.py --report report.json --out feedback.json
```
