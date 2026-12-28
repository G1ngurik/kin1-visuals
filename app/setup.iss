[Setup]
AppId={{8B7F2C9A-4D3B-4E1A-9F5E-7A1B2C3D4E5F}
AppName=KIN1 Visuals
AppVersion=0.8.4
AppPublisher=KIN1
AppPublisherURL=https://t.me/erafox
DefaultDirName={autopf}\KIN1 Visuals
DefaultGroupName=KIN1 Visuals
DisableProgramGroupPage=yes
OutputBaseFilename=KIN1 Visuals Setup
OutputDir=dist
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\kin1_visuals.exe
SetupIconFile=kin1.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"

[Files]
Source: "dist\kin1_visuals.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "kin1.ico"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\KIN1 Visuals"; Filename: "{app}\kin1_visuals.exe"
Name: "{group}\Uninstall KIN1 Visuals"; Filename: "{uninstallexe}"
Name: "{autodesktop}\KIN1 Visuals"; Filename: "{app}\kin1_visuals.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\kin1_visuals.exe"; Description: "Launch KIN1 Visuals"; Flags: nowait postinstall skipifsilent
