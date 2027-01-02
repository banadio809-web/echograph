; EchoGraph Control Panel — Inno Setup installer script
; Build:  ISCC.exe control-panel\desktop\echograph.iss   (after PyInstaller build)
; Output: control-panel\dist\EchoGraph-Setup-1.0.0.exe  (installs a native Windows app)

#define MyAppName "EchoGraph Control Panel"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "EchoGraph"
#define MyAppExeName "EchoGraph.exe"

[Setup]
AppId={{8E7B3C4A-2F1D-4E5A-9B6C-3E1C0A5B7001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\EchoGraph
DefaultGroupName=EchoGraph
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE.txt
SetupIconFile=echograph.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=EchoGraph-Setup-{#MyAppVersion}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\EchoGraph\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\EchoGraph Control Panel"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall EchoGraph"; Filename: "{uninstallexe}"
Name: "{autodesktop}\EchoGraph Control Panel"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch EchoGraph Control Panel"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Local scan outputs are user data — never deleted silently. (Documents the policy.)
Type: files; Name: "{app}\wp_audit_out\*"