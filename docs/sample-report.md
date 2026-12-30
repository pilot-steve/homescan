> **Example only.** The devices, addresses and findings below are made up. The layout and advice come from homescan's own report code.

# Home network scan 2

2026-01-08T01:00:00+00:00 to 2026-01-08T01:24:00+00:00

Devices: 4. Suspected findings: 3 (1 new, 1 resolved, 2 recurring).
Local model: not used.

## Top fixes

1. **Telnet is exposed** on 192.168.1.1: Turn off Telnet in the device's admin page and use SSH if you need remote access.
2. **SMBv1 is enabled** on 192.168.1.20: Samba (Linux or NAS): set `server min protocol = SMB2` under `[global]` in `smb.conf`, then restart Samba.

## Devices

| Address | Hardware address | Open ports | Notes |
|---|---|---|---|
| 192.168.1.1 | 02:00:00:00:00:01 | 23 telnet, 53 domain, 80 http | - |
| 192.168.1.20 | 02:00:00:00:00:20 | 445 microsoft-ds Samba | **new device** |
| 192.168.1.30 | 02:00:00:00:00:30 | 22 ssh OpenSSH, 8080 http nginx | this server: a self-scan does not show what other devices can reach |
| 192.168.1.60 | 02:00:00:00:00:60 | - | - |

## Findings

All findings are suspected until you confirm them. Each proof of concept only reads from the device. Run it from another computer on your home network.

### HIGH: Telnet is exposed

- Where: 192.168.1.1, port 23
- Evidence: open port 23, service telnet (`config:23`)

**Proof of concept**

```bash
nc -v -w 5 192.168.1.1 23
```

Problem present if: It connects and may show a login prompt. Don't enter a password.

**Remedy**

1. Turn off Telnet in the device's admin page and use SSH if you need remote access.
2. If it can't be turned off, update the firmware, or move the device to a guest network or replace it.

Then run the proof of concept again: the sign above should be gone.

### HIGH: SMBv1 is enabled

- Where: 192.168.1.20, port 445
- Evidence: nmap smb-protocols listed SMBv1 (`config:smbv1`)

**Proof of concept**

```bash
nmap -Pn -p 445 --script smb-protocols 192.168.1.20
```

Problem present if: The output lists "NT LM 0.12 (SMBv1)".

**Remedy**

1. Samba (Linux or NAS): set `server min protocol = SMB2` under `[global]` in `smb.conf`, then restart Samba.
2. Windows, in an administrator PowerShell: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`, then reboot.
3. Older scanners, printers and media players may need SMBv1; check them afterwards.

Then run the proof of concept again: the sign above should be gone.

### INFO: HTTP Missing Security Headers

- Where: 192.168.1.30, port 8080
- Evidence: matched at http://192.168.1.30:8080 (`nuclei:http-missing-security-headers`)

**Proof of concept**

```bash
curl -sSk -m 10 -D - -o /dev/null 'http://192.168.1.30:8080'
```

Problem present if: These headers are absent from the reply: x-frame-options, x-content-type-options

**Remedy**

1. If you maintain this website, add the missing headers in its web server or proxy, then reload it.
2. On routers, printers and other sealed devices you can't add headers: install updates and limit who can reach the page.

```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
```

Then run the proof of concept again: the sign above should be gone.

## Resolved since last scan

- 192.168.1.30: FTP is exposed

## Not tested

- Known CVEs and default passwords (use the deep profile to include these)
- UDP services such as UPnP, and firmware versions
- Printer data ports 515 and 9100-9107: listed if open, but not probed, to avoid printing pages
- Devices that were off or asleep during the scan
- 192.168.1.60: fragile device: presence check only
