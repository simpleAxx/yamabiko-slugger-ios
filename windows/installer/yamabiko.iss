#ifndef MyAppVersion
  #define MyAppVersion "3.8.9"
#endif

#ifndef DistDir
  #define DistDir "..\dist\portable"
#endif

#ifndef OutputDirPath
  #define OutputDirPath "..\dist"
#endif

#ifndef OutputName
  #define OutputName "Yamabiko-Windows-v" + MyAppVersion + "-x64-Setup"
#endif

[Setup]
AppId={{B6E2A914-7D4C-48E1-9E23-6A0E1B9C5F42}
AppName=Yamabiko
AppVersion={#MyAppVersion}
AppPublisher=theslugger (Unofficial Native Client for tsubasa)
AppPublisherURL=https://github.com/theslugger/yamabiko-slugger
DefaultDirName={autopf}\Yamabiko
DefaultGroupName=Yamabiko
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
OutputDir={#OutputDirPath}
OutputBaseFilename={#OutputName}
CloseApplications=yes
CloseApplicationsFilter=Yamabiko.exe,yamabiko-daemon.exe
SetupLogging=yes
MinVersion=10.0
UsePreviousAppDir=yes
UsePreviousTasks=yes
RestartApplications=no
UninstallDisplayIcon={app}\Yamabiko.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
Source: "{#DistDir}\Yamabiko.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\yamabiko-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DistDir}\WINTUN-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Yamabiko"; Filename: "{app}\Yamabiko.exe"
Name: "{group}\Uninstall Yamabiko"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Yamabiko"; Filename: "{app}\Yamabiko.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Yamabiko.exe"; Description: "Launch Yamabiko"; Flags: nowait postinstall skipifsilent runasoriginaluser

; Service removal runs from [Code] so its exit code is checked.

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Service"
; Logs/cache only; user config under {localappdata}\Yamabiko is kept for reinstall.
Type: filesandordirs; Name: "{localappdata}\Yamabiko\logs"
Type: filesandordirs; Name: "{localappdata}\Yamabiko\cache"

[Code]
const
  FILE_ATTRIBUTE_REPARSE_POINT = $400;
  INVALID_FILE_ATTRIBUTES = $FFFFFFFF;

function GetFileAttributesW(lpFileName: String): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function IsReparsePoint(Path: String): Boolean;
var
  Attrs: Cardinal;
begin
  Attrs := GetFileAttributesW(Path);
  Result := (Attrs <> INVALID_FILE_ATTRIBUTES) and
    ((Attrs and FILE_ATTRIBUTE_REPARSE_POINT) <> 0);
end;

function CompareVersion(A, B: String): Integer;
var
  AP, BP: TArrayOfString;
  I, AV, BV, N: Integer;
begin
  AP := StringSplit(A, ['.'], stExcludeEmpty);
  BP := StringSplit(B, ['.'], stExcludeEmpty);
  N := GetArrayLength(AP);
  if GetArrayLength(BP) > N then N := GetArrayLength(BP);
  for I := 0 to N - 1 do
  begin
    AV := 0; BV := 0;
    if I < GetArrayLength(AP) then AV := StrToIntDef(AP[I], 0);
    if I < GetArrayLength(BP) then BV := StrToIntDef(BP[I], 0);
    if AV < BV then begin Result := -1; Exit; end;
    if AV > BV then begin Result := 1; Exit; end;
  end;
  Result := 0;
end;

function InitializeSetup(): Boolean;
var
  InstalledVersion: String;
begin
  Result := True;
  { Downgrade guard: ignoreversion on [Files] would otherwise let an
    old installer silently overwrite a newer install. }
  if RegQueryStringValue(HKLM,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\{B6E2A914-7D4C-48E1-9E23-6A0E1B9C5F42}_is1',
      'DisplayVersion', InstalledVersion) then
  begin
    if CompareVersion('{#MyAppVersion}', InstalledVersion) < 0 then
    begin
      MsgBox('A newer Yamabiko version (' + InstalledVersion +
        ') is already installed. Downgrading to {#MyAppVersion} is blocked; uninstall first if you really need the old version.',
        mbError, MB_OK);
      Result := False;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  TokenDir: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    if FileExists(ExpandConstant('{app}\yamabiko-daemon.exe')) then
    begin
      if not Exec(ExpandConstant('{app}\yamabiko-daemon.exe'),
          '--uninstall-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
        Log('Failed to launch yamabiko-daemon.exe --uninstall-service')
      else if ResultCode <> 0 then
      begin
        Log('yamabiko-daemon.exe --uninstall-service exited with code ' +
          IntToStr(ResultCode));
        if not UninstallSilent then
          MsgBox('Removing the Yamabiko service failed (exit code ' +
            IntToStr(ResultCode) + '). The service may need manual removal.',
            mbError, MB_OK);
      end;
    end;
  end;
  if CurUninstallStep = usPostUninstall then
  begin
    { Recursive delete of the ProgramData dir only when it is a real
      directory, never through a junction/symlink. }
    TokenDir := ExpandConstant('{commonappdata}\Yamabiko');
    if DirExists(TokenDir) then
    begin
      if IsReparsePoint(TokenDir) then
        Log('Skipping delete of reparse point: ' + TokenDir)
      else
        DelTree(TokenDir, True, True, True);
    end;
  end;
end;
