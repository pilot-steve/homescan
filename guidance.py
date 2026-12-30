"""Proof-of-concept commands and remedies for findings.

PoC commands only read. They never log in, send a payload, or change the target.
They are built here from fixed patterns, never by the model or from text a device sent.
"""
from __future__ import annotations

import re

SAFE_URL = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:/[A-Za-z0-9._~/%+@=,-]*)?")

# Header -> nginx line. Only headers that are safe to describe with a fixed value.
HEADERS = {
    "strict-transport-security": 'add_header Strict-Transport-Security "max-age=31536000" always;  # HTTPS sites only',
    "content-security-policy": "add_header Content-Security-Policy-Report-Only \"default-src 'self'\" always;  # test, then enforce",
    "permissions-policy": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
    "x-frame-options": 'add_header X-Frame-Options "SAMEORIGIN" always;',
    "x-content-type-options": 'add_header X-Content-Type-Options "nosniff" always;',
    "x-permitted-cross-domain-policies": 'add_header X-Permitted-Cross-Domain-Policies "none" always;',
    "referrer-policy": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    "cross-origin-opener-policy": 'add_header Cross-Origin-Opener-Policy "same-origin" always;',
    "cross-origin-resource-policy": 'add_header Cross-Origin-Resource-Policy "same-origin" always;',
}

# check id -> (command, what shows the problem). {h} is the address, {p} the port.
POC = {
    "config:smbv1": ("nmap -Pn -p 445 --script smb-protocols {h}", 'The output lists "NT LM 0.12 (SMBv1)".'),
    "config:2375": ("curl -sS -m 10 http://{h}:{p}/version", "Docker version details come back without a login."),
    "config:11434": ("curl -sS -m 10 http://{h}:{p}/api/tags", "Your installed models are listed without a login."),
    "config:1234": ("curl -sS -m 10 http://{h}:{p}/v1/models", "Your models are listed without a login."),
}
SERVICE_POC = {
    "Redis": ("redis-cli -h {h} -p {p} PING", "It answers PONG. NOAUTH means a password is set."),
    "Telnet": ("nc -v -w 5 {h} {p}", "It connects and may show a login prompt. Don't enter a password."),
    "FTP": ("nc -v -w 5 {h} {p}", "It connects and shows a line starting with 220."),
}

# check id -> remedy steps
REMEDY = {
    "config:smbv1": ["Samba (Linux or NAS): set `server min protocol = SMB2` under `[global]` in `smb.conf`, then restart Samba.",
                     "Windows, in an administrator PowerShell: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`, then reboot.",
                     "Older scanners, printers and media players may need SMBv1; check them afterwards."],
    "config:2375": ["Remove `tcp://0.0.0.0:2375` from Docker's `daemon.json` or service options, then restart Docker.",
                    "For remote access, use `docker context` over SSH instead."],
    "config:11434": ["Remove any `OLLAMA_HOST=0.0.0.0` setting so Ollama goes back to `127.0.0.1`, then restart it.",
                     "If other devices need it, put it behind a proxy with a login or allow only their addresses in the firewall."],
    "config:1234": ["In LM Studio's server settings, turn off serving on the local network, then restart its server."],
    "config:5555": ["On the device, open Developer options and turn off USB and wireless debugging."],
    "nuclei:prometheus-metrics": ["If you don't use metrics, turn the endpoint off in the application's settings.",
                                  "Otherwise allow only your monitoring server. In nginx: `location /metrics { allow <monitoring IP>; deny all; }`"],
    "nuclei:swagger-api": ["Turn off the API documentation page on live systems, or require a login for it.",
                           "Check that every API call it lists enforces its own login and permissions."],
}
SERVICE_REMEDY = {
    "Telnet": ["Turn off Telnet in the device's admin page and use SSH if you need remote access.",
               "If it can't be turned off, update the firmware, or move the device to a guest network or replace it."],
    "FTP": ["Turn off FTP on the device and use SFTP or SMB2/3 for file transfers.",
            "If you must keep it, disable anonymous access and allow only known addresses."],
    "VNC": ["Turn off VNC, or allow it only from trusted addresses or through Tailscale, with a strong password."],
    "RDP": ["Turn off Remote Desktop, or limit it to trusted addresses in the firewall and require Network Level Authentication."],
    "Redis": ["In `redis.conf`, set `bind 127.0.0.1`, `protected-mode yes` and a strong `requirepass`, then restart Redis."],
    "MongoDB": ["In `mongod.conf`, set `net.bindIp: 127.0.0.1` and `security.authorization: enabled`, create an admin user, then restart."],
}
# nuclei template folder -> fallback remedy
CATEGORY_REMEDY = {
    "http/exposed-panels": ["Allow the admin page only from trusted addresses, and turn off remote management.",
                            "Use a strong, unique password and install the latest firmware or software update."],
    "http/exposures": ["Block this path in the web server or remove the file from the web folder.",
                       "If it shows passwords, keys or tokens, treat them as leaked and replace them."],
    "http/misconfiguration": ["Turn off or restrict the exposed feature in the application's settings, and install updates."],
    "ssl": ["Allow only TLS 1.2 and 1.3. In nginx: `ssl_protocols TLSv1.2 TLSv1.3;`",
            "Replace expired, weak or mismatched certificates. A self-signed certificate is common on home devices."],
    "network": ["If you don't need this service, turn it off. Otherwise allow only trusted addresses and install updates."],
}


def _by_title(table: dict, title: str):
    return next((v for k, v in table.items() if title.startswith(k)), None)


def poc(f: dict) -> tuple[str, str]:
    """Return (read-only command, what a vulnerable result looks like)."""
    h, p, check, title = f["host"], f["port"], f["check"], f["title"]
    if check.startswith("config:"):
        command, sign = (POC.get(check) or _by_title(SERVICE_POC, title)
                         or ("nc -vz -w 5 {h} {p}", "The connection succeeds. This shows only that the port is open."))
        return command.format(h=h, p=p), sign
    url = f.get("url") or ""
    if SAFE_URL.fullmatch(url):
        if f.get("category") == "ssl":
            host = url.split("/")[2]
            return (f"openssl s_client -connect {host if ':' in host else host + ':443'} </dev/null",
                    "Compare the protocol and certificate details with the finding.")
        if check == "nuclei:http-missing-security-headers":
            names = [m for m in f.get("matches", []) if m in HEADERS]
            return (f"curl -sSk -m 10 -D - -o /dev/null '{url}'",
                    "These headers are absent from the reply: " + ", ".join(names or f.get("matches", []))
                    if f.get("matches") else "Security headers are absent from the reply.")
        return (f"curl -sSk -m 10 -i '{url}' | head -n 40",
                "The page or data named in this finding comes back without a login.")
    if p:
        return f"nc -vz -w 5 {h} {p}", "The connection succeeds. This shows only that the port is open."
    return "", ""


def remedy(f: dict) -> tuple[list[str], str]:
    """Return (steps, config snippet)."""
    check, category = f["check"], f.get("category") or ""
    if check == "nuclei:http-missing-security-headers":
        lines = [HEADERS[m] for m in f.get("matches", []) if m in HEADERS]
        steps = ["If you maintain this website, add the missing headers in its web server or proxy, then reload it.",
                 "On routers, printers and other sealed devices you can't add headers: install updates and limit who can reach the page."]
        return steps, "\n".join(lines)
    steps = REMEDY.get(check) or (_by_title(SERVICE_REMEDY, f["title"]) if check.startswith("config:") else None)
    if not steps:
        steps = [s for s in [f.get("fix")] if s]
        steps += next((v for k, v in CATEGORY_REMEDY.items() if category.startswith(k)), [])
    return steps or ["Turn off the feature if you don't need it. Otherwise limit who can reach it and install updates."], ""
