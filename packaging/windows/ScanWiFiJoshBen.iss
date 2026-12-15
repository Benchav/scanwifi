; Inno Setup script for Scan WiFi JoshBen (per-user install)
#ifndef MyAppVersion
  #define MyAppVersion "0.7.0"
#endif
#ifndef MyAppVersionNumeric
  #define MyAppVersionNumeric "0.7.0.0"
#endif

#define MyAppName "Scan WiFi JoshBen"
#define MyAppPublisher "Scan WiFi JoshBen"
#define MyAppExeName "ScanWiFiJoshBen.exe"
#define MyAppSourceDir "..\..\dist\ScanWiFiJoshBen"
#define MyOutputDir "..\..\dist"

[Setup]
AppId={{8D4B2F7A-3B1C-4B0F-9E6F-6A2C7D1E9A51}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion={#MyAppVersionNumeric}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoProductTextVersion={#MyAppVersion}
VersionInfoTextVersion={#MyAppVersion}
VersionInfoCopyright={#MyAppPublisher}
VersionInfoOriginalFileName=ScanWiFiJoshBen-Setup-{#MyAppVersion}.exe
DefaultDirName={localappdata}\Programs\ScanWiFiJoshBen
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir={#MyOutputDir}
OutputBaseFilename=ScanWiFiJoshBen-Setup-{#MyAppVersion}
SetupIconFile=scanwifi.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
DisableDirPage=auto
ChangesAssociations=no
UninstallDisplayName={#MyAppName}

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear acceso directo en el escritorio"; GroupDescription: "Accesos directos:"; Flags: unchecked

[Files]
Source: "{#MyAppSourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\Desinstalar {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Iniciar {#MyAppName}"; Flags: nowait postinstall skipifsilent

; User data lives in %LOCALAPPDATA%\ScanWiFiJoshBen and is intentionally kept on uninstall.
