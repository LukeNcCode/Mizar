; Mizar Windows Installer Script for Inno Setup 6
; Builds Mizar-v<ver>-windows-x86_64-setup.exe (zero-admin per-user install with consistent HKCU shell integration & user PATH)

#ifndef MyAppVersion
  #define MyAppVersion "0.2.4"
#endif

#ifndef MyBuildDir
  #define MyBuildDir "..\target\release"
#endif

#ifndef MyOutputDir
  #define MyOutputDir "..\dist"
#endif

#ifndef MyOutputBaseFilename
  #define MyOutputBaseFilename "Mizar-v" + MyAppVersion + "-windows-x86_64-setup"
#endif

[Setup]
AppId={{9A7E4C91-5B3D-4F2A-9E81-7C6D5E4F3A21}
AppName=Mizar
AppVersion={#MyAppVersion}
AppVerName=Mizar {#MyAppVersion}
AppPublisher=Mizar Open Source
AppPublisherURL=https://github.com/LukeNcCode/Mizar
AppSupportURL=https://github.com/LukeNcCode/Mizar/issues
AppUpdatesURL=https://github.com/LukeNcCode/Mizar/releases
DefaultDirName={autopf}\Mizar
DefaultGroupName=Mizar
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\assets\icons\icon.ico
UninstallDisplayIcon={app}\mizar-gui.exe
UninstallDisplayName=Mizar {#MyAppVersion}
OutputDir={#MyOutputDir}
OutputBaseFilename={#MyOutputBaseFilename}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesAssociations=yes
ChangesEnvironment=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Default.isl,ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
english.GroupAdditionalIcons=Additional icons:
english.GroupWindowsIntegration=Windows Integration:
english.TaskDesktopIcon=Create a desktop shortcut
english.TaskShellIntegration=Register Explorer Preview Pane, Context Menu, and .mzf / .mzb / .mzx file icons
english.TaskAddToPath=Add 'mizar' CLI to user PATH
english.StatusRegisteringShell=Registering Windows Explorer Preview Pane and file associations...
english.LaunchMizar=Launch Mizar
english.UninstallMizar=Uninstall Mizar

chinesesimplified.GroupAdditionalIcons=附加图标：
chinesesimplified.GroupWindowsIntegration=Windows 系统集成：
chinesesimplified.TaskDesktopIcon=创建桌面快捷方式
chinesesimplified.TaskShellIntegration=注册资源管理器预览窗格、右键菜单与文件图标 (.mzf / .mzb / .mzx)
chinesesimplified.TaskAddToPath=将 mizar 命令行工具加入用户 PATH 环境变量
chinesesimplified.StatusRegisteringShell=正在注册 Windows 资源管理器预览窗格与文件关联...
chinesesimplified.LaunchMizar=启动 Mizar
chinesesimplified.UninstallMizar=卸载 Mizar

[Tasks]
Name: "desktopicon"; Description: "{cm:TaskDesktopIcon}"; GroupDescription: "{cm:GroupAdditionalIcons}"; Flags: checkedonce
Name: "shellintegration"; Description: "{cm:TaskShellIntegration}"; GroupDescription: "{cm:GroupWindowsIntegration}"; Flags: checkedonce
Name: "addtopath"; Description: "{cm:TaskAddToPath}"; GroupDescription: "{cm:GroupWindowsIntegration}"; Flags: checkedonce

[Files]
Source: "{#MyBuildDir}\mizar-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MyBuildDir}\mizar.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MyBuildDir}\mizar_preview.dll"; DestDir: "{app}"; Flags: ignoreversion; BeforeInstall: RenameLockedPreviewDll
Source: "{#MyBuildDir}\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README_EN.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\COPYING"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
; Clean up legacy Start Menu shortcuts from older versions or previous installer language
Type: files; Name: "{group}\Mizar (开阳星).lnk"
Type: files; Name: "{group}\Uninstall Mizar.lnk"
Type: files; Name: "{group}\卸载 Mizar.lnk"

[Icons]
Name: "{group}\Mizar"; Filename: "{app}\mizar-gui.exe"; IconFilename: "{app}\mizar-gui.exe"; IconIndex: 0
Name: "{group}\{cm:UninstallMizar}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Mizar"; Filename: "{app}\mizar-gui.exe"; IconFilename: "{app}\mizar-gui.exe"; IconIndex: 0; Tasks: desktopicon; Check: ShouldCreateDesktopIcon

[Run]
Filename: "{app}\mizar.exe"; Parameters: "preview register"; StatusMsg: "{cm:StatusRegisteringShell}"; Flags: runhidden waituntilterminated; Tasks: shellintegration; Check: not WizardSilent
Filename: "{app}\mizar-gui.exe"; Description: "{cm:LaunchMizar}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\mizar-gui.exe"; Flags: nowait skipifnotsilent; Check: ShouldAutoRelaunch

[UninstallRun]
Filename: "{app}\mizar.exe"; Parameters: "preview unregister"; RunOnceId: "MizarUnregisterShell"; Flags: runhidden waituntilterminated

[Code]
const
  EnvironmentKey = 'Environment';
  UninstallRegKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{9A7E4C91-5B3D-4F2A-9E81-7C6D5E4F3A21}_is1';

var
  PrevInstallDir: string;

function InitializeSetup: Boolean;
var
  Dir: string;
begin
  PrevInstallDir := '';
  if RegQueryStringValue(HKEY_CURRENT_USER, UninstallRegKey, 'InstallLocation', Dir) or
     RegQueryStringValue(HKEY_LOCAL_MACHINE, UninstallRegKey, 'InstallLocation', Dir) then
  begin
    PrevInstallDir := RemoveBackslashUnlessRoot(Trim(Dir));
  end;
  Result := True;
end;

function IsSameDirUpgrade: Boolean;
begin
  Result := (PrevInstallDir <> '') and
            (CompareText(PrevInstallDir, RemoveBackslashUnlessRoot(ExpandConstant('{app}'))) = 0);
end;

function ShouldCreateDesktopIcon: Boolean;
begin
  // Never recreate the Desktop shortcut during silent in-place auto-updates
  // (avoids resetting icon layout, resurrecting deleted icons, or triggering DeskPad/Fences "(2).lnk" duplicates).
  if WizardSilent and IsSameDirUpgrade then
  begin
    Result := False;
    Exit;
  end;
  // On interactive in-place upgrade, leave an existing Desktop\Mizar.lnk untouched.
  if IsSameDirUpgrade and FileExists(ExpandConstant('{autodesktop}\Mizar.lnk')) then
  begin
    Result := False;
    Exit;
  end;
  Result := True;
end;

function ShouldAutoRelaunch: Boolean;
begin
  Result := ExpandConstant('{param:AUTORELAUNCH|0}') = '1';
end;

procedure CleanupOldPreviewDlls;
var
  FindRec: TFindRec;
  AppDir: string;
begin
  AppDir := ExpandConstant('{app}');
  if FindFirst(AppDir + '\mizar_preview.dll.old.*', FindRec) then
  begin
    try
      repeat
        DeleteFile(AppDir + '\' + FindRec.Name);
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

procedure RenameLockedPreviewDll;
var
  DllPath, BackupPath: string;
begin
  DllPath := ExpandConstant('{app}\mizar_preview.dll');
  if FileExists(DllPath) then
  begin
    if not DeleteFile(DllPath) then
    begin
      BackupPath := DllPath + '.old.' + GetDateTimeString('yyyymmddhhnnss', '', '');
      RenameFile(DllPath, BackupPath);
    end;
  end;
end;

procedure EnvAddPath(Path: string);
var
  Paths: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Paths) then
    Paths := '';

  if Pos(';' + Uppercase(Path) + ';', ';' + Uppercase(Paths) + ';') > 0 then
    Exit;

  if Length(Paths) > 0 then
    if Paths[Length(Paths)] <> ';' then
      Paths := Paths + ';';
  Paths := Paths + Path;

  RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Paths);
end;

procedure EnvRemovePath(Path: string);
var
  Paths: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Paths) then
    Exit;

  P := Pos(';' + Uppercase(Path) + ';', ';' + Uppercase(Paths) + ';');
  if P = 0 then
    Exit;

  Delete(Paths, P, Length(Path));
  StringChangeEx(Paths, ';;', ';', True);
  if Length(Paths) > 0 then
    if Paths[1] = ';' then
      Delete(Paths, 1, 1);
  if Length(Paths) > 0 then
    if Paths[Length(Paths)] = ';' then
      Delete(Paths, Length(Paths), 1);

  RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Paths);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    CleanupOldPreviewDlls;
    if WizardIsTaskSelected('addtopath') then
      EnvAddPath(ExpandConstant('{app}'));
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    CleanupOldPreviewDlls;
    EnvRemovePath(ExpandConstant('{app}'));
  end;
end;
