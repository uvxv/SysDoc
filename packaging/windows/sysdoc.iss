; User-scoped Inno Setup 6 installer definition for System Doctor (SysDoc).
; Installs under %LOCALAPPDATA%\Programs\SysDoc without requiring Administrator UAC.
;
; Parameterized CLI compile example:
;   ISCC.exe /DAppVersion=1.0.0 /DStageDir="C:\path\to\dist\stage" /DOutputDir="C:\path\to\dist" packaging\windows\sysdoc.iss

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

#ifndef StageDir
  #define StageDir "..\..\dist\stage"
#endif

#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

#ifndef AppArch
  #define AppArch "x86_64"
#endif

#ifndef OutputBaseFilename
  #define OutputBaseFilename "sysdoc-" + AppVersion + "-windows-" + AppArch + "-setup"
#endif

[Setup]
AppId={{8E9A7442-6740-4F49-8C35-A23F507C91B4}
AppName=System Doctor (SysDoc)
AppVersion={#AppVersion}
AppVerName=System Doctor (SysDoc) {#AppVersion}
AppPublisher=System Doctor Contributors
DefaultDirName={autopf}\SysDoc
DefaultGroupName=System Doctor (SysDoc)
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
#if Ver >= 0x06030000
ArchitecturesAllowed=x64compatible arm64
ArchitecturesInstallIn64BitMode=x64compatible arm64
#else
ArchitecturesAllowed=x64 arm64
ArchitecturesInstallIn64BitMode=x64 arm64
#endif
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
LicenseFile={#StageDir}\LICENSE
SetupIconFile={#StageDir}\assets\light\sysdoc-app-icon-light.ico
UninstallDisplayIcon={app}\assets\light\sysdoc-app-icon-light.ico
ChangesEnvironment=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut for System Doctor"; GroupDescription: "Additional shortcuts:"

[Files]
Source: "{#StageDir}\bin\sysdoc-cli.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\bin\engine_manifest.json"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\bin\sysdoc.cmd"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\bin\sysdoc-gui.cmd"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\python\*"; DestDir: "{app}\python"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\wheels\*"; DestDir: "{app}\wheels"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\assets\*"; DestDir: "{app}\assets"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\pyproject.toml"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\System Doctor"; Filename: "{app}\bin\sysdoc-gui.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\assets\light\sysdoc-app-icon-light.ico"; Comment: "System Doctor (SysDoc) Desktop Application"
Name: "{group}\System Doctor CLI Guide"; Filename: "{app}\README.md"
Name: "{autodesktop}\System Doctor"; Filename: "{app}\bin\sysdoc-gui.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\assets\light\sysdoc-app-icon-light.ico"; Comment: "System Doctor (SysDoc) Desktop Application"; Tasks: desktopicon
