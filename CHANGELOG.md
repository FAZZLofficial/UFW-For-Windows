# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## [1.2.0] - unreleased

### Added
- `ufw update` and `ufw update --check` with a daily background check that can be turned off.
- `--json` output for information commands.
- `ufw backup` and `ufw restore` with preview, dry run and automatic backups.
- PowerShell tab completion (`ufw completion install`).
- German language (`ufw config set language de`).
- `--no-color`, `--ascii`, `--lang` and support for `NO_COLOR`.
- CI workflow and a signing pipeline that stays inactive until it is configured.

### Changed
- Product name is now "UFW for Windows". The installer upgrades existing installations in place.
- Status table adapts to the terminal width.
- New logo and installer artwork.
- Release builds are created as drafts.

### Fixed
- Rules with an IPv4 subnet were not recognised again (Windows stores a dotted mask), so they could be added twice or not deleted by definition.
- Uninstall message boxes could block a silent uninstall.
- The log folder in `ProgramData` could be owned and altered by a non-administrator. It is now restricted to administrators; an existing folder with other permissions is renamed to `UFW-Windows.untrusted-*` and created anew.

## [1.1.2]

### Fixed
- `ufw delete <port>` deletes by port when the number is outside the rule list.

## [1.1.1]

### Fixed
- `ufw status` without arguments failed.

## [1.1.0]

### Added
- Full UFW rule syntax, per-user installation, safer installer.

## [1.0.1]

### Fixed
- Strict port validation.

## [1.0.0]

### Added
- First release.
