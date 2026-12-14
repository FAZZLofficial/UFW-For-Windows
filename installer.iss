; UFW for Windows - Inno Setup script
; Build with build.cmd (requires Inno Setup 6)

#define MyAppName "UFW for Windows"
#ifndef MyAppVersion
  #define VersionHandle FileOpen(SourcePath + "VERSION")
  #define MyAppVersion Trim(FileRead(VersionHandle))
  #expr FileClose(VersionHandle)
#endif
#define MyAppPublisher "FAZZL"
#define MyAppURL "https://github.com/FAZZLofficial/UFW-For-Windows"
#define MyAppExeName "ufw.cmd"

[Setup]
; AppId must stay constant so that newer versions upgrade the existing installation.
AppId={{E68BC201-9F24-4B2E-8E1A-8519B53EFA32}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
AppComments=Linux UFW compatible firewall command line for Windows Defender Firewall
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
VersionInfoCompany={#MyAppPublisher}
VersionInfoProductTextVersion={#MyAppVersion}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
DefaultDirName={autopf}\UFW-Windows
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputBaseFilename=UFW-Windows-Setup-v{#MyAppVersion}
OutputDir=dist
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Install mode: the user chooses "all users" (administrator, Program Files, usable by any
; user) or "only for me" (no administrator needed, usable only by the installing user).
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline dialog
UsePreviousPrivileges=yes
UsePreviousAppDir=yes
ChangesEnvironment=yes
Uninstallable=yes
SetupLogging=yes
LicenseFile=LICENSE

; --- Branding & Icons ---
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\icon.ico
WizardImageFile=WizardImage.bmp,WizardImage-2x.bmp
WizardSmallImageFile=WizardSmall.bmp,WizardSmall-2x.bmp
#ifdef SignToolName
SignTool={#SignToolName}
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[CustomMessages]
english.PurgeRules=Do you also want to delete all firewall rules created by UFW (rules named "UFW-*")?%n%nYes = delete the rules.%nNo = keep the rules active.
german.PurgeRules=Möchten Sie auch alle von UFW erstellten Firewall-Regeln (Namen "UFW-*") löschen?%n%nJa = Regeln löschen.%nNein = Regeln beibehalten.
english.PurgeFailed=The UFW firewall rules could not be removed. Run the uninstaller as administrator, or run "ufw reset" before uninstalling.
german.PurgeFailed=Die UFW-Firewall-Regeln konnten nicht entfernt werden. Führen Sie den Deinstaller als Administrator aus oder führen Sie vorher "ufw reset" aus.
english.NoPowerShell=Windows PowerShell 5.1 was not found. UFW for Windows requires it.
german.NoPowerShell=Windows PowerShell 5.1 wurde nicht gefunden. UFW for Windows benötigt es.
english.SidFailed=The user identity for the per-user installation could not be determined. Use the all-users installation mode instead.
german.SidFailed=Die Benutzerkennung für die Installation nur für diesen Benutzer konnte nicht ermittelt werden. Verwenden Sie stattdessen die Installation für alle Benutzer.

[Files]
Source: "ufw.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "ufw.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "VERSION"; DestDir: "{app}"; Flags: ignoreversion
Source: "lib\*.ps1"; DestDir: "{app}\lib"; Flags: ignoreversion
Source: "lang\*.json"; DestDir: "{app}\lang"; Flags: ignoreversion
Source: "completion\ufw-completion.ps1"; DestDir: "{app}\completion"; Flags: ignoreversion
Source: "CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "icon.ico"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
Type: files; Name: "{app}\logo.jpg"

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""{app}\ufw.ps1"" completion uninstall"; Flags: runhidden; RunOnceId: "UfwCompletion"

[UninstallDelete]
Type: files; Name: "{app}\ufw.install.json"

[Code]
const
    AllUsersEnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
    CurrentUserEnvKey = 'Environment';
    InstallInfoName = 'ufw.install.json';

function PowerShellPath(): string;
begin
    Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

function InitializeSetup(): Boolean;
begin
    Result := FileExists(PowerShellPath());
    if not Result then
        MsgBox(CustomMessage('NoPowerShell'), mbCriticalError, MB_OK);
end;

// Returns the SID of the account running setup (empty string on failure).
function GetCurrentUserSid(): string;
var
    TmpFile, Cmd: string;
    ResultCode: Integer;
    Lines: TArrayOfString;
begin
    Result := '';
    TmpFile := ExpandConstant('{tmp}\ufw-sid.txt');
    DeleteFile(TmpFile);
    Cmd := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value | Out-File -FilePath ''' + TmpFile + ''' -Encoding ASCII"';
    if Exec(PowerShellPath(), Cmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    begin
        if LoadStringsFromFile(TmpFile, Lines) and (GetArrayLength(Lines) > 0) then
            Result := Trim(Lines[0]);
    end;
    DeleteFile(TmpFile);
end;

// True when the installation was made for all users (or is a legacy 1.0.x installation).
function IsAllUsersInstall(): Boolean;
var
    Json: AnsiString;
begin
    Result := True;
    if LoadStringFromFile(ExpandConstant('{app}\' + InstallInfoName), Json) then
        Result := (Pos('"InstallMode":"CurrentUser"', string(Json)) = 0);
end;

function EnvRoot(AllUsers: Boolean): Integer;
begin
    if AllUsers then
        Result := HKEY_LOCAL_MACHINE
    else
        Result := HKEY_CURRENT_USER;
end;

function EnvKey(AllUsers: Boolean): string;
begin
    if AllUsers then
        Result := AllUsersEnvKey
    else
        Result := CurrentUserEnvKey;
end;

procedure AddToPath(AllUsers: Boolean; PathToAdd: string);
var
    CurrentPath: string;
begin
    if not RegQueryStringValue(EnvRoot(AllUsers), EnvKey(AllUsers), 'Path', CurrentPath) then
        CurrentPath := '';
    if Pos(';' + Uppercase(PathToAdd) + ';', ';' + Uppercase(CurrentPath) + ';') = 0 then
    begin
        if (CurrentPath <> '') and (CurrentPath[Length(CurrentPath)] <> ';') then
            CurrentPath := CurrentPath + ';';
        CurrentPath := CurrentPath + PathToAdd;
        RegWriteExpandStringValue(EnvRoot(AllUsers), EnvKey(AllUsers), 'Path', CurrentPath);
    end;
end;

procedure RemoveFromPath(AllUsers: Boolean; PathToRemove: string);
var
    CurrentPath, Augmented, Target: string;
    P: Integer;
begin
    if not RegQueryStringValue(EnvRoot(AllUsers), EnvKey(AllUsers), 'Path', CurrentPath) then
        Exit;
    // Work on ";entry;entry;" so that every entry is delimited the same way.
    Augmented := ';' + CurrentPath + ';';
    Target := ';' + PathToRemove + ';';
    P := Pos(Uppercase(Target), Uppercase(Augmented));
    while P > 0 do
    begin
        Augmented := Copy(Augmented, 1, P - 1) + ';' + Copy(Augmented, P + Length(Target), Length(Augmented));
        P := Pos(Uppercase(Target), Uppercase(Augmented));
    end;
    CurrentPath := Copy(Augmented, 2, Length(Augmented) - 2);
    RegWriteExpandStringValue(EnvRoot(AllUsers), EnvKey(AllUsers), 'Path', CurrentPath);
end;

procedure WriteInstallInfo(AllUsers: Boolean);
var
    Sid, Json, Source: string;
begin
    if CompareText(ExpandConstant('{param:SOURCE|}'), 'winget') = 0 then
        Source := 'winget'
    else
        Source := 'setup';

    if AllUsers then
    begin
        Json := '{"Version":"{#MyAppVersion}","InstallMode":"AllUsers","OwnerSid":"","OwnerName":"","InstallSource":"' + Source + '"}';
    end
    else
    begin
        Sid := GetCurrentUserSid();
        if Sid = '' then
            SuppressibleMsgBox(CustomMessage('SidFailed'), mbError, MB_OK, IDOK);
        Json := '{"Version":"{#MyAppVersion}","InstallMode":"CurrentUser","OwnerSid":"' + Sid + '","OwnerName":"' + ExpandConstant('{username}') + '","InstallSource":"' + Source + '"}';
    end;
    SaveStringToFile(ExpandConstant('{app}\' + InstallInfoName), Json, False);
end;

// Removes all firewall rules created by UFW (names "UFW-*"). Needs administrator rights.
function PurgeFirewallRules(): Boolean;
var
    ResultCode: Integer;
    Cmd: string;
begin
    Cmd := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-NetFirewallRule -Name ''UFW-*'' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"';
    Result := Exec(PowerShellPath(), Cmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

procedure SecureStateFolder();
var
    ResultCode: Integer;
begin
    if not Exec(PowerShellPath(), '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\ufw.ps1') + '" __secure-state',
        '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
        Log('The state folder could not be secured.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
    AllUsers: Boolean;
begin
    if CurStep = ssPostInstall then
    begin
        AllUsers := IsAdminInstallMode();
        WriteInstallInfo(AllUsers);
        if AllUsers then
            SecureStateFolder();
        AddToPath(AllUsers, ExpandConstant('{app}'));
    end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
    AllUsers, PurgeRules: Boolean;
    Answer: Integer;
begin
    if CurUninstallStep = usUninstall then
    begin
        AllUsers := IsAllUsersInstall();
        RemoveFromPath(AllUsers, ExpandConstant('{app}'));

        // Rules are kept by default (safe default). Silent: /PURGERULES=1 removes them.
        if UninstallSilent() then
            PurgeRules := (ExpandConstant('{param:PURGERULES|0}') = '1')
        else
        begin
            Answer := MsgBox(CustomMessage('PurgeRules'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2);
            PurgeRules := (Answer = IDYES);
        end;

        if PurgeRules then
        begin
            if not PurgeFirewallRules() then
                SuppressibleMsgBox(CustomMessage('PurgeFailed'), mbError, MB_OK, IDOK);
        end;
    end;
end;
