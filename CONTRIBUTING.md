# Contributing

Thanks for helping. Please open an issue before larger changes.

## Setup
No dependencies are needed to run the tool. For builds install Inno Setup 6, for linting PSScriptAnalyzer.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-UfwParser.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-UfwFeatures.ps1
pwsh -NoProfile -Command "Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1"
```

## Rules
- Must run on Windows PowerShell 5.1 and PowerShell 7.
- `.ps1` files are ASCII. Translated text belongs in `lang\*.json` (UTF-8); add every key to every file.
- Never touch firewall rules that are not named `UFW-*`.
- Tests must not change the firewall. Dot-source `tests\Guard.ps1` and mock what you need.
- Do not rename JSON fields without raising `schemaVersion`.
- A new command also goes into `$script:CommandNames` and the completion script.
- No credentials, certificates or keys in the repository.

Contributions are licensed under GPLv3.
