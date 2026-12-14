<p align="center">
  <img src="assets/banner.webp" alt="UFW for Windows" width="800">
</p>

<p align="center">
  <a href="https://github.com/FAZZLofficial/UFW-For-Windows/releases/latest"><img src="https://img.shields.io/github/v/release/FAZZLofficial/UFW-For-Windows?label=release" alt="Latest release"></a>
  <a href="https://github.com/FAZZLofficial/UFW-For-Windows/actions/workflows/ci.yml"><img src="https://github.com/FAZZLofficial/UFW-For-Windows/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/FAZZLofficial/UFW-For-Windows/releases"><img src="https://img.shields.io/github/downloads/FAZZLofficial/UFW-For-Windows/total" alt="Downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/FAZZLofficial/UFW-For-Windows" alt="License: GPLv3"></a>
</p>

**UFW for Windows** lets you manage Windows Defender Firewall with the commands you know from Linux: `ufw allow 80/tcp`, `ufw status`, `ufw delete 2`. It is a small PowerShell tool with no dependencies, for Windows 10/11 and Windows Server.

<p align="center">
  <a href="https://github.com/FAZZLofficial/UFW-For-Windows/releases/latest"><b>Download the latest release</b></a> ·
  <a href="https://www.fazzl.dev">fazzl.dev</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

> Features marked **1.2** are part of version 1.2.0, which is not released yet.

## Quick start

Windows Defender Firewall is normally already on and blocks incoming connections, so usually you only open what you need. Open PowerShell **as Administrator**:

```powershell
ufw status verbose                                        # state, default policies, UFW rules
ufw allow 80,443/tcp                                      # web server
ufw allow from 192.168.1.0/24 to any port 3306 proto tcp  # database, local network only
ufw status numbered
ufw delete 2                                              # remove a rule again
```

Add `--dry-run` to any command to see what it would do without changing anything.

`ufw status` lists only the rules created by UFW. Windows keeps its own rules, for example for Remote Desktop or OpenSSH. A `ufw deny` rule **overrides** those, so never deny the port you are connected through. `ufw enable` is only needed if the status shows `inactive`.

## Permissions and safety

UFW for Windows has no user accounts or roles of its own. What you may do is decided by Windows.

| Commands | Administrator needed |
|---|---|
| `status`, `show`, `version`, `help`, `config`, `completion`, `update --check`, anything with `--dry-run` | no |
| `backup` | no, if you can write to the target folder |
| `allow`, `deny`, `reject`, `delete`, `default`, `logging`, `enable`, `disable`, `reload`, `reset`, `restore` | **yes** |
| `update` (installing) | installation for all users: Windows asks for it |

- **Install for all users on servers.** The program files are then in `Program Files`, where only administrators can change them. An "only for me" installation is in your user profile: any program running under your account could alter it, and you run it as administrator to change rules.
- The "only this account" check of a per-user installation is a convenience, not a security boundary.
- Only rules named `UFW-*` are changed or removed.
- `enable`, `delete`, `reset`, `restore` and `update` ask before they act (`--force` skips the question, except for unsigned updates). `disable`, `default`, `allow` and `deny` act immediately.
- `restore`, `reset` and `delete` write a backup first.
- Changes and failed attempts are logged to `%ProgramData%\UFW-Windows\logs` (per-user installation: `%LOCALAPPDATA%`). For all-users installations that folder can only be changed by administrators; other local users can read it.

## Installation

### Setup program

Download `UFW-Windows-Setup-vX.Y.Z.exe` from the [releases page](https://github.com/FAZZLofficial/UFW-For-Windows/releases/latest) and run it. You can choose:

| Mode | Administrator for setup | Who can use it |
|---|---|---|
| All users | yes | every account (changing rules needs administrator) |
| Only for me | no | the installing account only (changing rules needs administrator) |

Unattended:

```powershell
.\UFW-Windows-Setup-v1.2.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /ALLUSERS
```

Use `/CURRENTUSER` for a per-user installation. Open a new terminal afterwards so that `ufw` is on the `PATH`.

Windows may show a warning when you start it, see [below](#why-does-windows-warn-about-the-installer).

### Why does Windows warn about the installer?

The setup program is **not digitally signed**, so Windows SmartScreen may say "Windows protected your PC" and list an unknown publisher.

**Why:** a code signing certificate is either paid and renewed regularly, or granted by a program that has to accept the project first. UFW for Windows is a free open-source project and has neither yet. Signing is planned for later.

**What the warning means:** Windows does not know who published the file. It is not a malware detection. It also does not prove that a file is safe, so check where yours came from:

1. Download only from the [releases page of this repository](https://github.com/FAZZLofficial/UFW-For-Windows/releases).
2. From 1.2.0 on, compare the checksum with `SHA256SUMS.txt` from the same release:

   ```powershell
   Get-FileHash .\UFW-Windows-Setup-v1.2.0.exe -Algorithm SHA256
   ```

3. Read the code if you like. The tool is plain PowerShell, the installer script is `installer.iss`, and you can build the setup yourself with `build.cmd`.

If the source and the checksum are right, choose **More info → Run anyway**. If your antivirus reports malware, do not run the file and [open an issue](https://github.com/FAZZLofficial/UFW-For-Windows/issues).

### Portable

Clone the repository and run `.\ufw.cmd` from the folder.

## Updating (1.2)

```powershell
ufw version
ufw update --check     # only look for a new release
ufw update             # download, verify and install, after asking
```

- Only stable releases from this repository are considered.
- The download is checked against the release checksum (and against the signature, once releases are signed). If a check fails, nothing is run.
- Because releases are unsigned, `ufw update` shows a notice and only installs after you confirm at the keyboard.
- Versions before 1.2.0 have no `update` command: run the new setup once by hand. Rules and the install mode are kept.

**Update check:** at most once a day, `ufw` asks GitHub for the latest version in a separate background process and shows a one-line notice. The request contains no information about your computer or rules. There is no telemetry. It is skipped for redirected output, `--json`, `--dry-run` and CI. Turn it off with `ufw config set update-check off` or the environment variable `UFW_NO_UPDATE_CHECK=1`.

## Commands

| Command | Purpose |
|---|---|
| `status [numbered] [verbose]` | state and rules |
| `enable`, `disable`, `reload` | switch the firewall (all profiles) |
| `allow`, `deny`, `reject <rule>` | add a rule |
| `delete <number\|port>` / `delete allow\|deny <rule>` | remove rules |
| `default allow\|deny incoming\|outgoing` | default policy |
| `logging on\|off\|low\|medium\|high\|full` | Windows firewall log |
| `show added\|listening\|raw` | rules as commands, open ports, raw details |
| `reset` | remove all UFW rules, restore defaults, disable |
| `backup [file]`, `restore <file>` | **1.2** save and restore the configuration |
| `config`, `completion`, `update` | **1.2** settings, tab completion, updates |
| `version`, `help` | information |

Options: `--dry-run`, `--force`, and since **1.2** `--json`, `--no-color`, `--ascii`, `--lang en|de`.

Exit codes: `0` success, `1` error (invalid input, missing rights, rule not found, failed update).

### Rule syntax

```text
ufw allow|deny|reject [in|out] [on IFACE] [proto tcp|udp|icmp|icmpv6|ah|esp|gre]
                      [from SRC [port P]] [to DST [port P]] [program "PATH"] [comment "TEXT"]
ufw allow|deny|reject <port>[,<port>...][/tcp|/udp]
ufw allow|deny|reject <service>[/tcp|/udp]
```

```powershell
ufw allow 25565                          # TCP and UDP
ufw allow 7000:7010/udp
ufw allow from 192.168.1.0/24 to any port 3389 proto tcp
ufw allow out to 10.0.0.5 port 443 proto tcp
ufw deny from 45.33.32.1
ufw allow program "C:\Apps\game.exe" comment "game server"
```

Services include `ssh` (22), `http` (80), `https` (443), `rdp` (3389), `dns` (53), `smtp` (25), `smb` (445), `mssql` (1433), `mysql` (3306), `postgres` (5432), `winrm-http` (5985), `wireguard` (51820). The full list is in `ufw.ps1`.

## Backup and restore (1.2)

```powershell
ufw backup C:\Temp\firewall.json
ufw restore C:\Temp\firewall.json --dry-run    # preview only
ufw restore C:\Temp\firewall.json              # preview, confirm, apply
```

- Only rules created by UFW (`UFW-*`) are saved or changed. Other firewall rules are never touched.
- By default missing rules are added. Identical rules are skipped and contradicting rules are reported and left alone.
- `--replace` also removes UFW rules that are not in the file. `--settings` also applies default policies, logging and enabled state.
- An automatic backup is written before `restore`, `reset` and `delete`; the last 20 are kept in `%ProgramData%\UFW-Windows\backups` (per-user installation: `%LOCALAPPDATA%`).
- The file is validated like typed input. Nothing in it is executed.

## JSON output (1.2)

```powershell
(ufw --json status | ConvertFrom-Json).data.rules
```

Supported by `status`, `show`, `version`, `update --check`, `config`, `backup`, `completion status` and `restore --dry-run`. Commands that change the firewall reject `--json`. Every response has the same envelope:

```json
{
  "schemaVersion": 1,
  "tool": "ufw",
  "toolVersion": "1.2.0",
  "command": "status",
  "success": true,
  "data": {
    "active": true,
    "logging": "off",
    "defaults": { "incoming": "deny", "outgoing": "allow", "routed": "disabled" },
    "rules": [
      {
        "number": 1,
        "action": "allow",
        "direction": "in",
        "protocol": "tcp",
        "from": { "addresses": [], "ports": [] },
        "to": { "addresses": [], "ports": ["22"] },
        "interface": null,
        "program": null,
        "comment": null,
        "enabled": true,
        "command": "ufw allow in proto tcp to any port 22"
      }
    ]
  },
  "error": null,
  "warnings": []
}
```

On failure `success` is `false`, `data` is `null`, `error` holds `code` and `message`, and the exit code is `1`. JSON output is ASCII and always English. New fields may be added within a `schemaVersion`; renaming or removing one increases it.

## Tab completion (1.2)

```powershell
ufw completion install      # adds a marked block to your PowerShell profile
ufw completion status
ufw completion uninstall
```

Works in Windows PowerShell 5.1 and PowerShell 7+. `ufw sta` + <kbd>Tab</kbd> gives `ufw status`. It uses fixed lists only: no network, no administrator rights, nothing is executed. Profile scripts need an execution policy such as `RemoteSigned`.

## Language and appearance (1.2)

```powershell
ufw config set language de     # en (default), de, auto
ufw --lang de status
```

Command names stay English. Colors are turned off by `--no-color`, the `NO_COLOR` variable or redirected output. `--ascii` avoids box-drawing characters. To add a language, copy `lang\en.json` to `lang\<code>.json` and translate the values.

## Compatibility

| System | Status |
|---|---|
| Windows 11, Windows 10 | supported |
| Windows Server 2016, 2019, 2022, 2025 | supported |
| Windows PowerShell 5.1 | required (used by `ufw.cmd`) |
| PowerShell 7+ | can call `ufw`; tab completion supported |
| Windows Terminal and the classic console | supported |

## Differences to Linux UFW

| Linux UFW | UFW for Windows |
|---|---|
| First matching rule wins | **Block rules always win**; order cannot be configured |
| `insert` | not supported |
| `limit` | not supported (no rate limiting in Windows Firewall) |
| `reject` answers the sender | silently drops, like `deny` |
| `app` profiles | not supported, use `program <path>` |
| `route`, routed policy | not supported |
| Separate `(v6)` rules | Windows covers IPv4 and IPv6 when no address is given |

Rules are named `UFW-<number>-<hash>` in the group `UFW`.

## Troubleshooting

| Problem | Solution |
|---|---|
| `ufw` is not recognised | Open a new terminal after installing. |
| "Administrator privileges are required" | Start PowerShell as Administrator. |
| "Confirmation required but no interactive input" | Add `--force` in scripts. |
| Locked out risk when enabling remotely | Allow your port first, e.g. `ufw allow 22/tcp`. |
| A rule has no effect | Look for a blocking rule: block wins over allow. Group policy can also override local rules. |
| Completion does not load | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then open a new window. |
| Update check fails | The computer is offline or GitHub limited the address; everything else keeps working. |

## FAQ

**Does it replace Windows Defender Firewall?** No. It only creates and reads rules in it.

**Will it change my existing rules?** No. Only `UFW-*` rules.

**Are rules removed on uninstall?** Only if you choose so (silent: `/PURGERULES=1`). They are kept by default.

**Does it need the internet?** No. Only the update check and `ufw update` connect to GitHub.

## Development

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-UfwParser.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-UfwFeatures.ps1
.\build.cmd        # unsigned installer in dist\ (needs Inno Setup 6)
```

The unit tests do not change the firewall. See [CONTRIBUTING.md](CONTRIBUTING.md), [RELEASE.md](RELEASE.md), [ROADMAP.md](ROADMAP.md) and [SECURITY.md](SECURITY.md).

## Disclaimer

An independent, clean-room implementation inspired by the command syntax of Canonical's Uncomplicated Firewall. Not affiliated with or endorsed by Canonical Ltd., Ubuntu or Microsoft Corporation. Windows and Windows Defender are trademarks of Microsoft Corporation.

## License

[GNU General Public License v3.0](LICENSE) - Copyright (c) 2026 FAZZL.
