# Security Policy

## Supported versions
Security fixes are made for the latest release.

## Reporting a vulnerability
Please do not open a public issue. Use **Security → Report a vulnerability** on GitHub and include the version, Windows version, steps and impact.

## Design notes
- The tool runs elevated only when you start it elevated; it only changes rules named `UFW-*`.
- Settings, cache and backup files are read as data. Nothing in them is executed.
- Updates come only from this repository's releases, are checked against the SHA-256 checksum and, when releases are signed, the publisher. A checksum from the same release protects against damaged downloads, not against a compromised repository; signing closes that gap.
- No telemetry.
