# Hardening: a Windows PC, no special hardware

This guide assumes the common case: one Windows PC, an internet provider's router you cannot configure, and no Pi-hole. Everything here runs on the PC itself.

Work through it in order. Steps 1 to 3 give most of the protection; step 4 adds this project on top.

**Before you start:** open PowerShell as administrator (Start menu, type `PowerShell`, right-click, **Run as administrator**), then `cd` into this repository folder.

## 1. Turn on what Windows already has (2 minutes)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\harden_windows.ps1 -SetDns
```

What it does:

| Setting | What it stops |
|---|---|
| Quad9 DNS (`9.9.9.9`), encrypted where Windows 11 supports it | Free DNS service that refuses to look up known malware and phishing domains. This is the job a Pi-hole with threat lists would do, with no hardware. |
| Defender network protection | Any app connecting to a site Microsoft knows is malicious, not just the browser |
| Defender unwanted-app blocking | Adware, bundled toolbars, crypto miners |

The script prints what actually took effect. If a line says `off`, another antivirus is probably in charge, or Windows blocked the change. Not every setting is documented as available on Windows Home, so read that output rather than assuming.

**Check DNS:** open https://on.quad9.net in a browser. It should say you are using Quad9.

**Firefox users:** Firefox can send DNS straight to its own provider and skip Quad9. In Firefox settings, search for `DNS over HTTPS` and either turn it off or pick a custom provider of `https://dns.quad9.net/dns-query`.

**Optional ransomware protection:** add `-ControlledFolderAccess` to the command. It stops unknown programs from changing files in Documents, Pictures and similar folders. Trade-off: some legitimate apps (games saving to Documents, older editors) get blocked until you allow them in Windows Security, under **Ransomware protection**.

**Undo the DNS change:**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\harden_windows.ps1 -UndoDns
```

## 2. Keep Windows and apps updated

Most infections use holes that already have a fix. Leave Windows Update on automatic, and update your browser and anything that opens files from the internet (PDF reader, Office, Discord, games launchers).

## 3. Keep one backup that ransomware cannot reach

An external drive you unplug after each backup, or a cloud service that keeps old versions of files. This is the only thing on this page that helps after an infection has already happened.

## 4. Run Ghost Firewall every day

Needs Python 3.10+ from python.org. The Microsoft Store version cannot run as a background task.

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_daily_task.ps1 -StateDir C:\GhostFirewall\state
```

Once a day, as a background task, this:
1. Downloads the threat lists (domains and IP addresses).
2. Takes an endpoint snapshot: running programs, startup items, scheduled tasks, services, network connections, security events. The first snapshot becomes the baseline; later ones report what is new.
3. Loads the bad-IP list into Windows Firewall, blocking connections to known botnet servers and hijacked networks in both directions.
4. Writes `report.txt` in the state folder. Read it now and then: new startup items and unsigned programs talking to the internet are the lines that matter.

Run it once right away to check it works:

```powershell
Start-ScheduledTask -TaskName "Ghost Firewall daily"
```

A minute or two later `C:\GhostFirewall\state\report.txt` should exist, and Windows Defender Firewall (Advanced settings, Outbound Rules) should list rules named **Ghost Firewall Outbound 1** and so on.

**After installing new software**, delete `C:\GhostFirewall\state\endpoint_baseline.json` so the next run records a fresh baseline instead of reporting your new program forever. If the PC might already be infected when you first install this, the baseline includes the infection, so do steps 1 to 3 and a full Defender scan first.

**Remove everything:**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_daily_task.ps1 -Uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\apply_windows_firewall.ps1 -Remove
```

## What this setup still cannot do

- **Protect other devices.** Phones, consoles and smart TVs still use the router's DNS. A Pi-hole (or a router you control) is what covers the whole house; this project supports both if you add one later.
- **Stop a file you choose to run.** Defender is the only layer here that inspects files.
- **Watch this PC's DNS traffic** for tunneling or beaconing. The analyzer reads Pi-hole logs, which this setup does not have. Reading Windows' own DNS log is a possible future task.

## If you later get a Pi-hole or a configurable router

- **Pi-hole:** pass its log with `-LogPath` when installing the task, and load `blocklist.txt` into Pi-hole (see `README.md`).
- **Router running Linux (OpenWrt, a mini PC):** generate the IP list with `--ip-blocklist-format nftables` and load it with `nft -f`.
- **Router with an IP-list feature (OPNsense, pfSense and similar):** use the default plain format. Check your router's documentation for how it imports lists; this project has not been tested on a specific model.
- **Force every device through your filter:** block outgoing DNS (ports 53 and 853) on the router for everything except the Pi-hole.
