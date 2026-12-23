; Green Ping Client installer (NSIS 3). Built by packaging/windows/build.sh,
; which stages the files and passes VERSION, STAGE and OUTFILE.
;
; Installs: GreenPingClient.exe (app + service), wintun.dll, OpenVPN 2.7
; (openvpn.exe, tapctl.exe, libraries) and its ovpn-dco and tap-windows6
; drivers. User data in %ProgramData%\Green Ping Client is kept on uninstall.
; The first beta (called WG Client) is removed first; the service takes over
; its data.
;
; /UPDATE (from the app's own update): no questions, only the progress, and
; the app opens again at the end. /S shows nothing at all.

Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef VIVERSION
  !define VIVERSION "0.0.0.0"
!endif
!ifndef STAGE
  !define STAGE "stage"
!endif
!ifndef OUTFILE
  !define OUTFILE "Green-Ping-Client-${VERSION}-setup.exe"
!endif

!define NAME "Green Ping Client"
!define EXE "GreenPingClient.exe"
!define SERVICE "GreenPingClient"
!define RUNVALUE "GreenPingClient"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\GreenPingClient"
!define RUNKEY "Software\Microsoft\Windows\CurrentVersion\Run"
; The first beta, called WG Client.
!define OLDUNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\WGClient"
!define WEBVIEW2 "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"

Name "${NAME}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\${NAME}"
InstallDirRegKey HKLM "${UNINSTKEY}" "InstallLocation"
BrandingText "${NAME} ${VERSION}"

VIProductVersion "${VIVERSION}"
VIAddVersionKey /LANG=1033 "ProductName" "${NAME}"
VIAddVersionKey /LANG=1033 "FileDescription" "${NAME} setup"
VIAddVersionKey /LANG=1033 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Green Ping Client contributors"

!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchApp

Var Update

!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipWelcome
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipFinish
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Persian first: it is the default for this app; Windows picks English on
; other systems.
!insertmacro MUI_LANGUAGE "Farsi"
!insertmacro MUI_LANGUAGE "English"

LangString NeedsWin10 ${LANG_FARSI} "Green Ping Client به ویندوز ۱۰ یا ۱۱ (۶۴ بیتی) نیاز دارد."
LangString NeedsWin10 ${LANG_ENGLISH} "Green Ping Client needs 64-bit Windows 10 or 11."
LangString ServiceFailed ${LANG_FARSI} "سرویس Green Ping Client نصب نشد. برنامه را دوباره نصب کنید یا با پشتیبانی تماس بگیرید."
LangString ServiceFailed ${LANG_ENGLISH} "The Green Ping Client service could not be installed. Run the setup again or contact support."
LangString WebView2 ${LANG_FARSI} "در حال نصب Microsoft Edge WebView2 (برای نمایش برنامه)…"
LangString WebView2 ${LANG_ENGLISH} "Installing Microsoft Edge WebView2 (needed to show the app)…"
LangString Drivers ${LANG_FARSI} "در حال نصب درایورهای شبکه…"
LangString Drivers ${LANG_ENGLISH} "Installing network drivers…"
LangString Service ${LANG_FARSI} "در حال راه‌اندازی سرویس…"
LangString Service ${LANG_ENGLISH} "Starting the service…"

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP $(NeedsWin10)
    Abort
  ${EndIf}
  SetRegView 64
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  ${IfNot} ${Errors}
    StrCpy $Update "1"
  ${EndIf}
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

; Stops the service and closes the app so files can be replaced. No /T: an
; update's setup is a child of the app. openvpn.exe ends with the service.
!macro StopApp
  nsExec::Exec 'powershell -NoProfile -NonInteractive -Command "Stop-Service -Name ${SERVICE} -Force -ErrorAction SilentlyContinue"'
  Pop $0
  nsExec::Exec 'taskkill /F /IM ${EXE}'
  Pop $0
  Sleep 500
!macroend

!macro DeleteAdapter NAME
  nsExec::ExecToLog '"$INSTDIR\openvpn\tapctl.exe" delete "${NAME}"'
  Pop $0
!macroend

Function LaunchApp
  ; explorer.exe starts the app without the installer's administrator rights.
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\${EXE}"'
FunctionEnd

Function SkipWelcome
  ${If} $Update == "1"
    Abort
  ${EndIf}
FunctionEnd

Function SkipFinish
  ${If} $Update == "1"
    Call LaunchApp
    Abort
  ${EndIf}
FunctionEnd

; Removes the first beta (WG Client) with its own uninstaller, which keeps
; the user's data for the new service to take over.
Function RemoveOldBeta
  ReadRegStr $0 HKLM "${OLDUNINSTKEY}" "InstallLocation"
  ${If} $0 != ""
  ${AndIf} ${FileExists} "$0\uninstall.exe"
    ExecWait '"$0\uninstall.exe" /S _?=$0'
    RMDir /r "$0"
  ${EndIf}
  DeleteRegKey HKLM "${OLDUNINSTKEY}"
  DeleteRegValue HKCU "${RUNKEY}" "WGClient"
FunctionEnd

Section "Install"
  SetShellVarContext all
  Call RemoveOldBeta
  !insertmacro StopApp

  SetOutPath "$INSTDIR"
  File "${STAGE}\${EXE}"
  File "${STAGE}\wintun.dll"
  File "icon.ico"
  SetOutPath "$INSTDIR\openvpn"
  File /r "${STAGE}\openvpn\*.*"
  SetOutPath "$INSTDIR\drivers"
  File /r "${STAGE}\drivers\*.*"
  SetOutPath "$INSTDIR\licenses"
  File /r "${STAGE}\licenses\*.*"
  SetOutPath "$INSTDIR"

  ; Network drivers into the driver store; the service creates its adapters
  ; with tapctl when OpenVPN is first used. ovpn-dco needs Windows 10 2004
  ; (build 19041); build 20348 and later use its NetAdapterCx 2.1 build,
  ; like OpenVPN's own installer. Older systems use TAP only.
  DetailPrint $(Drivers)
  ReadRegStr $1 HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion" "CurrentBuildNumber"
  ${DisableX64FSRedirection}
  ${If} $1 >= 20348
    nsExec::ExecToLog '"$SYSDIR\pnputil.exe" /add-driver "$INSTDIR\drivers\ovpn-dco\Win11\ovpn-dco.inf" /install'
    Pop $0
  ${ElseIf} $1 >= 19041
    nsExec::ExecToLog '"$SYSDIR\pnputil.exe" /add-driver "$INSTDIR\drivers\ovpn-dco\Win10\ovpn-dco.inf" /install'
    Pop $0
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\pnputil.exe" /add-driver "$INSTDIR\drivers\tap-windows6\OemVista.inf" /install'
  Pop $0
  ${EnableX64FSRedirection}

  ; The app window needs WebView2 (part of Windows 11; most Windows 10
  ; machines have it through Edge).
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\${WEBVIEW2}" "pv"
  ReadRegStr $1 HKCU "Software\Microsoft\EdgeUpdate\Clients\${WEBVIEW2}" "pv"
  ${If} $0 == ""
  ${AndIf} $1 == ""
    DetailPrint $(WebView2)
    nsExec::ExecToLog 'powershell -NoProfile -NonInteractive -Command "$$ProgressPreference=\"SilentlyContinue\"; Invoke-WebRequest -UseBasicParsing https://go.microsoft.com/fwlink/p/?LinkId=2124703 -OutFile \"$TEMP\MicrosoftEdgeWebview2Setup.exe\""'
    Pop $0
    ExecWait '"$TEMP\MicrosoftEdgeWebview2Setup.exe" /silent /install' $0
    Delete "$TEMP\MicrosoftEdgeWebview2Setup.exe"
  ${EndIf}

  DetailPrint $(Service)
  nsExec::ExecToLog '"$INSTDIR\${EXE}" /installservice'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION $(ServiceFailed)
  ${EndIf}

  ; Shortcuts and start with Windows (in the tray).
  CreateShortcut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\icon.ico"
  CreateShortcut "$DESKTOP\${NAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\icon.ico"
  ; Same value name as the app's own "start with Windows" switch.
  WriteRegStr HKCU "${RUNKEY}" "${RUNVALUE}" '"$INSTDIR\${EXE}" /minimized'

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayName" "${NAME}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTKEY}" "Publisher" "Green Ping Client"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegStr HKLM "${UNINSTKEY}" "URLInfoAbout" "https://github.com/rgoogoonani/wg-client"
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${UNINSTKEY}" "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
  ; Setups the app downloaded to update itself.
  RMDir /r "$LOCALAPPDATA\${NAME}\setup"
  SetShellVarContext all
  ; Removing the service disconnects and removes the firewall rules.
  nsExec::ExecToLog '"$INSTDIR\${EXE}" /uninstallservice'
  Pop $0
  nsExec::Exec 'taskkill /F /IM ${EXE}'
  Pop $0
  !insertmacro DeleteAdapter "${NAME} OpenVPN"
  !insertmacro DeleteAdapter "${NAME} OpenVPN TAP"
  !insertmacro DeleteAdapter "${NAME} OpenVPN Test 1"
  !insertmacro DeleteAdapter "${NAME} OpenVPN Test 2"
  Sleep 500

  Delete "$SMPROGRAMS\${NAME}.lnk"
  Delete "$DESKTOP\${NAME}.lnk"
  DeleteRegValue HKCU "${RUNKEY}" "${RUNVALUE}"
  DeleteRegKey HKLM "${UNINSTKEY}"
  RMDir /r "$INSTDIR"
SectionEnd
