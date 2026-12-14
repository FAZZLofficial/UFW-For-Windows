# Releasing

## Checklist
1. Set the version in `VERSION` and add the `## [x.y.z]` section with a date to `CHANGELOG.md`.
2. In `README.md` remove the "not released yet" note.
3. Run both test files and `scripts\Test-Version.ps1`.
4. Merge to `main` and wait for CI (includes install and firewall tests on a disposable runner).
5. `git tag vX.Y.Z` and `git push origin vX.Y.Z`. The workflow creates a **draft** release.
6. Check the draft: installer and `SHA256SUMS.txt`. Test the installer on a test machine.
7. Publish the draft. Do not change the assets afterwards: the checksum must match.

## Code signing

Releases are unsigned until one of these is set up.

### SignPath Foundation (recommended, free for open source)
Conditions: <https://signpath.org/terms.html>. Among others: OSI licence, existing releases, MFA for all maintainers, manual approval of each signing request, and a code signing policy on the project page. Acceptance is at their discretion.

1. Apply at <https://signpath.org/apply>.
2. After acceptance create a project with a signing policy `release-signing` and two artifact configurations:
   - `scripts`: zip containing `ufw.ps1`, `lib/*.ps1`, `completion/*.ps1`, each signed with Authenticode.
   - `installer`: zip containing `UFW-Windows-Setup-v*.exe`, signed with Authenticode, product name `UFW for Windows`.
3. In GitHub set the variables `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG` and the secret `SIGNPATH_API_TOKEN`. The signing steps then run.
4. Add the required section to the README: "Free code signing provided by SignPath.io, certificate by SignPath Foundation", with team roles and a privacy statement.
5. In `lib\Update.ps1` set `$script:UpdatePublisher` to the certificate's common name (`SignPath Foundation`) **in the first signed release**. From then on `ufw update` accepts only signed installers from that publisher. Publisher alone does not tie a file to this project, so keep SignPath approvals manual.

The embedded uninstaller stays unsigned with this flow, because Inno Setup signs it during compilation.

### Own certificate
Azure Artifact Signing offers public certificates to organisations in several countries, but to individuals only in the USA and Canada. A commercial code signing certificate (stored in the certificate store or on a token) works with:

```powershell
.\scripts\Build-Release.ps1 -CertificateThumbprint <thumbprint>
```

This signs the scripts and the installer with SHA-256 and a timestamp, verifies, then writes the checksums. To also sign the uninstaller, pass Inno Setup `/S` and `/DSignToolName=` options.

Never commit certificates, keys or tokens. Self-signed certificates are for local testing only.

## WinGet (on hold)

WinGet publishing is not part of the release process yet. `scripts\New-WingetManifest.ps1 -InstallerPath <published setup>` writes the manifests for `FAZZL.UFW` when it is wanted. Submission is a pull request to `microsoft/winget-pkgs` with the files in `manifests/f/FAZZL/UFW/<version>/`, after `winget validate` and a Windows Sandbox test.
