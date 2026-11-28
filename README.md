<p align="center">
  <img src="logo.jpg" alt="UFW for Windows" width="220" />
</p>

# UFW for Windows Server (2016, 2019, 2022, 2025) & Windows 10 / 11

A native command line that emulates Linux **UFW (Uncomplicated Firewall)** on Windows. Rules are created in **Windows Defender Firewall** through the built-in `NetSecurity` PowerShell cmdlets. No service, daemon or agent is installed.

[![Release](https://img.shields.io/github/v/release/FAZZLofficial/UFW-For-Windows?style=flat-square)](https://github.com/FAZZLofficial/UFW-For-Windows/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202016%20|%202019%20|%202022%20|%202025%20|%20Windows%2010%2F11-blue?style=flat-square)](https://github.com/FAZZLofficial/UFW-For-Windows)

---

## What's new in 1.1.x

- **Install mode you choose:** *for all users* (administrator, Program Files, any administrator can manage it) or *only for me* (no administrator needed for installing; the installation can only be used by the user who installed it).
- **Access control:** every installation records its owner. A per-user installation refuses to run for any other Windows account. All changes require an elevated (administrator) shell.
- **More of the Linux UFW syntax:** `allow/deny/reject` with `in|out`, `on <interface>`, `proto`, `from ... port`, `to ... port`, comma lists, port ranges with `-` or `:`, ICMP, `program <exe>`, `comment`, `delete` by number or by rule, `default`, `logging`, `status numbered|verbose`, `show added|listening|raw`, `reload`, `reset`, `--dry-run`, `--force`.
- **Safety:** lock-out warning before `ufw enable` when your remote session's port has no allow rule, confirmation prompts (Linux style, skippable with `--force`), duplicate rules are skipped, input validation on every value.
- **Audit log** of all changes: `%ProgramData%\UFW-Windows\logs\ufw-audit.log` (all-users) or `%LOCALAPPDATA%\UFW-Windows\logs\ufw-audit.log` (per-user).
- **Installer:** supports Windows 10+/Server 2016+, upgrades in place (same AppId, rules are kept, old 1.0.x rules keep working), correct PATH handling for both install modes, optional rule removal on uninstall, silent switches.

---

## 🚀 Installation

### 1. Setup installer (recommended)
1. Download `UFW-Windows-Setup-v1.1.2.exe` from [GitHub Releases](https://github.com/FAZZLofficial/UFW-For-Windows/releases).
2. Run it. On the install-mode prompt choose:
   - **Install for all users** – needs administrator rights, installs to `C:\Program Files\UFW-Windows`, usable by everyone who can elevate.
   - **Install only for me** – installs to `%LOCALAPPDATA%\Programs\UFW-Windows`, usable only by your Windows account.
3. Open a **new** Administrator terminal (`cmd` or PowerShell) and run `ufw status`.

### 2. Updating
Run the newer setup file. It upgrades the existing installation in place, keeps the install mode and folder, and keeps your firewall rules. Your rules are never removed by an update.

### 3. Uninstalling
- **Windows Settings > Apps > Installed apps > UFW for Windows Server > Uninstall**.
- You are asked whether to also delete the firewall rules named `UFW-*`. The default is **No** (rules stay active). Remove them later with `ufw reset` or the prompt.
- The uninstaller always removes the folder and the PATH entry for the matching install mode.

### 4. Unattended / silent installation (SysAdmins & automation)
```cmd
:: all users (run from an elevated prompt)
UFW-Windows-Setup-v1.1.2.exe /VERYSILENT /NORESTART /ALLUSERS

:: only for the current user (no elevation needed)
UFW-Windows-Setup-v1.1.2.exe /VERYSILENT /NORESTART /CURRENTUSER
```
Silent uninstall that also removes the UFW rules:
```cmd
"C:\Program Files\UFW-Windows\unins000.exe" /VERYSILENT /PURGERULES=1
```

---

## 🔐 Security model

| | Install for all users | Install only for me |
|---|---|---|
| Location | `C:\Program Files\UFW-Windows` | `%LOCALAPPDATA%\Programs\UFW-Windows` |
| Who can run `ufw` | every user, status is read-only for non-admins | only the installing user (other accounts are refused) |
| Changing rules / firewall | administrator rights required | administrator rights required |
| Audit log | `%ProgramData%\UFW-Windows\logs` | `%LOCALAPPDATA%\UFW-Windows\logs` |

Notes:
- Windows Firewall rules are machine-wide. "Only for me" restricts **who may use the UFW command**; an administrator can still manage the Windows firewall directly.
- `ufw.install.json` (written by the installer) records the install mode and the owner's SID. Do not edit it.

---

## 🛠 Usage

### Rules
```powershell
ufw allow 80/tcp                       # single port
ufw allow 25565                        # TCP and UDP
ufw allow 80,443/tcp                   # port list
ufw allow 7000:7010/udp                # range (7000-7010 also works)
ufw allow ssh                          # service alias (see table below)
ufw allow in on Ethernet proto tcp from 192.168.1.0/24 to any port 3389
ufw allow out to 10.0.0.5 port 443 proto tcp
ufw allow proto icmp                   # ICMPv4 echo and friends
ufw allow program "C:\Apps\game.exe" comment "game server"
ufw deny from 45.33.32.1               # block an address completely
ufw reject 8080/tcp                    # Windows has no REJECT: this is a silent DENY
```
Grammar: `ufw allow|deny|reject [in|out] [on IFACE] [proto P] [from SRC [port P]] [to DST [port P]] [program PATH] [comment TEXT]`
`SRC`/`DST` accept `any`, an IP, a CIDR (`10.0.0.0/24`), an IP range (`10.0.0.1-10.0.0.9`), comma lists and the Windows keywords `localsubnet`, `dns`, `dhcp`, `wins`, `defaultgateway`, `intranet`, `internet`.

### Service aliases
| Alias | Port | Alias | Port |
|---|---|---|---|
| `ftp` | 21/tcp | `mysql` | 3306/tcp |
| `ssh` | 22/tcp | `rdp` | 3389/tcp |
| `telnet` | 23/tcp | `vnc` | 5900/tcp |
| `smtp` | 25/tcp | `winrm-http` / `winrm-https` | 5985 / 5986 /tcp |
| `dns` | 53/tcp+udp | `redis` | 6379/tcp |
| `dhcp` / `tftp` | 67/udp, 69/udp | `postgres` | 5432/tcp |
| `http` / `https` | 80/tcp, 443/tcp | `mongodb` | 27017/tcp |
| `kerberos` | 88/tcp+udp | `openvpn` / `wireguard` | 1194/udp, 51820/udp |
| `pop3` / `imap` / `smb` | 110, 143, 445 /tcp | `http-alt` / `https-alt` | 8080, 8443 /tcp |
| `ntp` / `snmp` / `syslog` | 123, 161, 514 /udp | `ldap` / `ldaps` | 389, 636 /tcp |

Full list: see `ufw.ps1` (`$script:Services`).

### Status, delete, enable
```powershell
ufw status                  # active/inactive and rules
ufw status verbose          # adds logging and default policies
ufw status numbered         # rules with numbers
ufw delete 2                # delete rule number 2 (asks for confirmation)
ufw delete allow 80/tcp     # delete by definition
ufw enable                  # firewall on for all profiles, also on startup
ufw disable
```

### Defaults, logging, maintenance
```powershell
ufw default deny incoming
ufw default allow outgoing
ufw logging medium          # off | low | medium | high | full  (on = low)
ufw reload
ufw reset                   # deletes all UFW rules, defaults, disables the firewall
ufw show added              # re-creatable ufw commands for all rules
ufw show listening          # listening TCP/UDP ports and their process
ufw show raw                # raw Windows firewall rule details
ufw version
```

### Global options
- `--dry-run` shows what would change without changing anything (no administrator rights needed).
- `--force` skips confirmation prompts (for scripts).

Example: `ufw --dry-run --force allow 443/tcp`

### Exit codes
`0` success, `1` error (also for denied access, invalid rule, or rule not found).

---

## ⚠️ Differences to Linux UFW

| Linux UFW | UFW for Windows |
|---|---|
| Rules are evaluated in order (first match) | Windows Firewall: **block rules always win** over allow rules; order is not configurable |
| `ufw insert N ...` | not supported (no ordering) |
| `ufw limit ...` (rate limiting) | not supported (Windows Firewall has no rate limiting). Use `allow` plus your own limits |
| `ufw reject` sends a reset/ICMP error | Windows has no REJECT; the rule drops packets silently |
| `ufw app list` / application profiles | not supported; use `program <path>` |
| `ufw route ...` / `default ... routed` | not supported |
| `ufw logging` | logs to the Windows log file `pfirewall.log` (set by `logging`) |
| IPv4 / IPv6 separate rules (`(v6)`) | handled by Windows automatically when no address is given |

---

## 🏗 Architecture & technical details

- **Backend:** `New-NetFirewallRule`, `Get-NetFirewallRule`, `Set-NetFirewallProfile` and related NetSecurity cmdlets.
- **Rule naming:** `UFW-<sequence>-<hash>` in the group `UFW`. The hash identifies the rule definition, so duplicates are detected. Rules from 1.0.x (`UFW-IN-Allow-...`) are still shown and can be deleted.
- **Rule isolation:** only rules named `UFW-*` are read, changed or removed. Other firewall rules are never touched.
- **Input validation:** every port, protocol, address, interface and program is validated before a rule is created. Nothing is passed to a shell.
- **Requirements:** Windows PowerShell 5.1 (built into Windows 10/11 and Server 2016+).

## 🧪 Tests

The parser and rule-building logic has offline unit tests that do not touch the firewall:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-UfwParser.ps1
```
The CI workflow runs them and checks the script syntax before building the installer.

## ⚖️ Disclaimer

This project is an independent, clean-room CLI implementation inspired by the syntax of Canonical's Uncomplicated Firewall (UFW). It is not affiliated with, endorsed by, or associated with Canonical Ltd., Ubuntu, or Microsoft Corporation. Windows and Windows Defender are registered trademarks of Microsoft Corporation.

## 📄 License

This project is licensed under the [GNU General Public License v3.0 (GPLv3)](LICENSE) - Copyright (c) 2026 FAZZL.
