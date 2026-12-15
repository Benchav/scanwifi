; Inno Setup script for Scan WiFi JoshBen (PWA-based per-user installer).
; Installs the signed Python runtime + backend/PWA served locally and never
; launches the unsigned classic ScanWiFiJoshBen.exe binary.

#ifndef MyAppVersion
  #define MyAppVersion "0.7.0"
#endif
#ifndef MyAppVersionNumeric
  #define MyAppVersionNumeric "0.7.0.0"
#endif

#define MyAppName "Scan WiFi JoshBen"
#define MyAppPublisher "Scan WiFi JoshBen"
#define MyAppSourceDir "..\..\instaladorwindows\app"
#define MyOutputDir "..\..\instaladorwindows\exe"

[Setup]
AppId={{8D4B2F7A-3B1C-4B0F-9E6F-6A2C7D1E9A51}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion={#MyAppVersionNumeric}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} PWA Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoProductTextVersion={#MyAppVersion}
VersionInfoTextVersion={#MyAppVersion}
VersionInfoCopyright={#MyAppPublisher}
VersionInfoOriginalFileName=ScanWiFiJoshBen-Setup-{#MyAppVersion}.exe
DefaultDirName={localappdata}\ScanWiFiJoshBen\app
DisableDirPage=yes
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir={#MyOutputDir}
OutputBaseFilename=ScanWiFiJoshBen-Setup-{#MyAppVersion}
SetupIconFile=scanwifi.ico
UninstallDisplayIcon={app}\assets\scanwifi.ico
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
ChangesAssociations=no
UsePreviousAppDir=no
SetupLogging=yes

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear acceso directo en el escritorio (Abrir Scan WiFi JoshBen)"; GroupDescription: "Accesos directos:"; Flags: unchecked

[Files]
Source: "{#MyAppSourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "pwa-stop.ps1"; Flags: dontcopy

[InstallDelete]
Type: files; Name: "{userstartup}\Scan WiFi JoshBen.lnk"

[Icons]
Name: "{group}\Abrir Scan WiFi JoshBen"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\pwa-open.ps1"" -Mode app"; WorkingDir: "{app}"; IconFilename: "{app}\assets\scanwifi.ico"; Comment: "Abrir Scan WiFi JoshBen en una ventana de aplicacion (inicia el backend si esta detenido)"
Name: "{group}\Instalar Scan WiFi JoshBen (abrir en Edge)"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\pwa-open.ps1"" -Mode install"; WorkingDir: "{app}"; IconFilename: "{app}\assets\scanwifi.ico"; Comment: "Abrir la pagina de instalacion PWA en Microsoft Edge"
Name: "{group}\Desinstalar Scan WiFi JoshBen"; Filename: "{uninstallexe}"
Name: "{userdesktop}\Abrir Scan WiFi JoshBen"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\pwa-open.ps1"" -Mode app"; WorkingDir: "{app}"; IconFilename: "{app}\assets\scanwifi.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\runtime\pythonw.exe"; Parameters: "-m scanwifi.desktop --no-browser --strict-port"; WorkingDir: "{app}\runtime"; Flags: nowait runhidden; StatusMsg: "Iniciando servicio local..."
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\pwa-open.ps1"" -Mode install"; Flags: nowait runhidden skipifsilent; StatusMsg: "Preparando Microsoft Edge..."

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\pwa-stop.ps1"""; RunOnceId: "StopScanWiFiPwaService"; Flags: runhidden

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\ScanWiFiJoshBen"; Flags: deletekey
Root: HKCU; Subkey: "Software\Classes\scanwifi"; ValueType: string; ValueName: ""; ValueData: "URL:Scan WiFi JoshBen Protocol"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\scanwifi"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\scanwifi\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{sys}\WindowsPowerShell\v1.0\powershell.exe"" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\pwa-open.ps1"" -Mode service -Protocol ""%1"""

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  ScriptPath: String;
begin
  Result := '';
  try
    ExtractTemporaryFile('pwa-stop.ps1');
    ScriptPath := ExpandConstant('{tmp}\pwa-stop.ps1');
    Exec(
      ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + ScriptPath + '"',
      '',
      SW_HIDE,
      ewWaitUntilTerminated,
      ResultCode
    );
  except
  end;
end;
