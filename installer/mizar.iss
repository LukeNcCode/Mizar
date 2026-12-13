; Mizar (开阳星) Windows Installer Script for Inno Setup 6
; Builds Mizar-v<ver>-windows-x86_64-setup.exe (zero-admin per-user default, with optional all-users & CLI PATH)

#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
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
AppName=Mizar (开阳星)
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
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
SetupIconFile=..\assets\mizar.ico
UninstallDisplayIcon={app}\mizar-gui.exe
UninstallDisplayName=Mizar (开阳星) {#MyAppVersion}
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
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut (创建桌面快捷方式)"; GroupDescription: "Additional icons:"; Flags: checkedonce
Name: "shellintegration"; Description: "Register Explorer Preview Pane, Context Menu & .mzf/.mzb/.mzx icons (注册资源管理器预览窗格、右键菜单与三挡文件图标)"; GroupDescription: "Windows Integration:"; Flags: checkedonce
Name: "addtopath"; Description: "Add 'mizar' CLI to user PATH (将 mizar 命令行工具加入 PATH 环境变量)"; GroupDescription: "Windows Integration:"; Flags: checkedonce

[Files]
Source: "{#MyBuildDir}\mizar-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MyBuildDir}\mizar.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MyBuildDir}\mizar_preview.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MyBuildDir}\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README_EN.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\COPYING"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Mizar (开阳星)"; Filename: "{app}\mizar-gui.exe"; IconFilename: "{app}\mizar-gui.exe"; IconIndex: 0
Name: "{group}\Uninstall Mizar"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Mizar"; Filename: "{app}\mizar-gui.exe"; IconFilename: "{app}\mizar-gui.exe"; IconIndex: 0; Tasks: desktopicon

[Run]
Filename: "{app}\mizar.exe"; Parameters: "preview register"; StatusMsg: "Registering Windows Explorer Preview Pane and file associations..."; Flags: runhidden waituntilterminated; Tasks: shellintegration
Filename: "{app}\mizar-gui.exe"; Description: "Launch Mizar (立即启动 Mizar 开阳星)"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\mizar.exe"; Parameters: "preview unregister"; RunOnceId: "MizarUnregisterShell"; Flags: runhidden waituntilterminated

[Code]
const
  EnvironmentKey = 'Environment';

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
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    EnvAddPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    EnvRemovePath(ExpandConstant('{app}'));
end;
