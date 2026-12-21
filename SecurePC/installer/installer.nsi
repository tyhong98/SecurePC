; SecurePC 설치 프로그램 (NSIS 3)
; 빌드: python build_installer.py  (makensis가 PATH에 있어야 함)
Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef STAGE
  !define STAGE "..\build\stage"
!endif
!ifndef OUTFILE
  !define OUTFILE "..\dist\SecurePC-Setup-${VERSION}.exe"
!endif
!define APP "SecurePC"
!define APP_KO "SecurePC 보안 진단 에이전트"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP}"
!define PY '"$INSTDIR\python\python.exe" -E -s "$INSTDIR\agent\agent.py"'
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define TRAY_CMD '"$INSTDIR\python\pythonw.exe" -E -s "$INSTDIR\agent\tray.py"'
!define SRV '"$INSTDIR\python\python.exe" -E -s "$INSTDIR\agent\server.py"'
!define ADMIN_URL "http://127.0.0.1:8470/"

; 실행 중인 트레이 아이콘 종료 (현재 세션은 정상 종료, 다른 세션은 강제 종료)
; 백그라운드 작업(관리 서버, 서버 동기화)을 멈춘 뒤 파일을 교체합니다
!macro StopTasks
  nsExec::Exec 'schtasks /Change /TN "\SecurePC\Server" /DISABLE'
  Pop $0
  nsExec::Exec 'schtasks /End /TN "\SecurePC\Server"'
  Pop $0
  nsExec::Exec 'schtasks /Change /TN "\SecurePC\ServerSync" /DISABLE'
  Pop $0
!macroend

!macro CloseTray
  FindWindow $0 "SecurePCTrayWnd" ""
  ${If} $0 <> 0
    SendMessage $0 ${WM_CLOSE} 0 0
    Sleep 800
  ${EndIf}
  nsExec::Exec 'powershell -NoProfile -Command "Get-Process python,pythonw -ErrorAction SilentlyContinue | Where-Object { $$_.Path -like \"$INSTDIR\*\" } | Stop-Process -Force"'
  Pop $0
!macroend

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "WinMessages.nsh"
!include "migrate_wsa.nsh"

Name "${APP_KO}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\${APP}"
InstallDirRegKey HKLM "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel admin
BrandingText "${APP} ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1042 "ProductName" "${APP}"
VIAddVersionKey /LANG=1042 "FileDescription" "${APP_KO} 설치"
VIAddVersionKey /LANG=1042 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1042 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1042 "LegalCopyright" "${APP}"

!define MUI_ABORTWARNING
!define MUI_ICON "icons\app.ico"
!define MUI_UNICON "icons\app.ico"
!define MUI_WELCOMEPAGE_TEXT "이 프로그램은 PC의 보안 설정(계정, 패치, 백신, 방화벽, IIS, .NET 등)을 점검하는 에이전트를 설치합니다.$\r$\n$\r$\n설치 후에는 매일 정해진 시각에 SYSTEM 권한으로 자동 진단하고, 보고서를 다음 위치에 저장합니다.$\r$\nC:\ProgramData\${APP}\reports$\r$\n$\r$\n에이전트는 설정을 읽기만 하며 시스템을 변경하지 않습니다."
!define MUI_COMPONENTSPAGE_SMALLDESC
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "지금 보안 진단 실행"
!define MUI_FINISHPAGE_RUN_FUNCTION RunScanNow

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Korean"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "64비트 Windows에서만 설치할 수 있습니다." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  Call RestoreServerChoice
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function RunScanNow
  Exec '"$INSTDIR\scan.cmd"'
FunctionEnd

Function StartTrayAsUser
  ; 설치 프로그램은 관리자 권한이므로 탐색기를 통해 일반 사용자 권한으로 트레이를 실행합니다
  ${If} ${FileExists} "$INSTDIR\SecurePC Tray.lnk"
    Exec '"$WINDIR\explorer.exe" "$INSTDIR\SecurePC Tray.lnk"'
  ${EndIf}
FunctionEnd

Section "에이전트 (필수)" SecCore
  SectionIn RO
  !insertmacro StopTasks
  !insertmacro CloseTray
  DeleteRegValue HKLM "${RUN_KEY}" "SecurePCTray"
  ; 0.4.0 이하(WinSecAgent)에서 업그레이드: 이전 버전을 멈추고, 데이터를 옮긴 뒤, 이전 설치를 지웁니다
  !insertmacro FindWinSecAgent
  ${If} $WsaDir != ""
    !insertmacro StopWinSecAgent
  ${EndIf}
  !insertmacro CopyWinSecAgentData
  ${If} $WsaDir != ""
    !insertmacro RemoveWinSecAgent
  ${EndIf}
  ; 단말 키와 관리 서버 DB 폴더 권한 확인과 복구 (0.5.0에서 망가진 권한도 고칩니다)
  ${If} ${FileExists} "$APPDATA\${APP}\*.*"
    !insertmacro RepairDataAcl
  ${EndIf}
  ; 업그레이드 시 이전 버전 파일 정리 (이전 설치가 확인될 때만)
  ${If} ${FileExists} "$INSTDIR\agent\agent.py"
    RMDir /r "$INSTDIR\python"
    RMDir /r "$INSTDIR\agent"
    RMDir /r "$INSTDIR\app"     ; 0.6.0+ 버전 폴더 (자동 업데이트로 받은 버전 포함)
    RMDir /r "$INSTDIR\icons"
  ${EndIf}
  SetOutPath "$INSTDIR"
  File /r "${STAGE}\*"
  CreateDirectory "$APPDATA\${APP}\reports"
  ; 보고서 폴더: SYSTEM/Administrators만 쓰기, 사용자는 읽기 (SYSTEM 작업 폴더 변조 방지)
  nsExec::Exec 'icacls "$APPDATA\${APP}" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /Q'
  Pop $0

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_KO}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${APP}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\icons\app.ico"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" 30000

  CreateDirectory "$SMPROGRAMS\${APP}"
  CreateShortCut "$SMPROGRAMS\${APP}\지금 보안 진단.lnk" "$INSTDIR\scan.cmd" "" "$INSTDIR\icons\app.ico" 0
  CreateShortCut "$SMPROGRAMS\${APP}\최근 진단 보고서.lnk" "$APPDATA\${APP}\reports\latest.html" "" "$SYSDIR\shell32.dll" 70
  CreateShortCut "$SMPROGRAMS\${APP}\보고서 폴더.lnk" "$APPDATA\${APP}\reports"
  CreateShortCut "$SMPROGRAMS\${APP}\자동 진단 상태.lnk" "$INSTDIR\status.cmd" "" "$INSTDIR\icons\app.ico" 0
  CreateShortCut "$SMPROGRAMS\${APP}\SecurePC 제거.lnk" "$INSTDIR\uninstall.exe"
  Delete "$SMPROGRAMS\${APP}\제거.lnk"
  ; 0.3.0 이하가 공용 바탕 화면에 만든 바로 가기 정리 (이제 사용자 바탕 화면에 만듭니다)
  Delete "$DESKTOP\${APP} 보안 진단.lnk"
SectionEnd

Section "매일 자동 진단 (09:00, SYSTEM)" SecTask
  DetailPrint "작업 스케줄러에 자동 진단을 등록하는 중..."
  nsExec::ExecToLog '${PY} install --time 09:00'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "자동 진단 등록에 실패했습니다 (코드 $0).$\r$\n나중에 관리자 명령 프롬프트에서 다음을 실행하세요:$\r$\n$\"$INSTDIR\SecurePC.cmd$\" install" /SD IDOK
  ${EndIf}
SectionEnd

Section "트레이 아이콘 (로그인 시 자동 실행)" SecTray
  CreateShortCut "$INSTDIR\SecurePC Tray.lnk" "$INSTDIR\python\pythonw.exe" '-E -s "$INSTDIR\agent\tray.py"' "$INSTDIR\icons\app.ico" 0
  CreateShortCut "$SMPROGRAMS\${APP}\트레이 아이콘 실행.lnk" "$INSTDIR\python\pythonw.exe" '-E -s "$INSTDIR\agent\tray.py"' "$INSTDIR\icons\app.ico" 0
  CreateShortCut "$SMPROGRAMS\${APP}\진단 현황 대시보드.lnk" "$APPDATA\${APP}\reports\dashboard.html" "" "$INSTDIR\icons\app.ico" 0
  WriteRegStr HKLM "${RUN_KEY}" "SecurePCTray" '${TRAY_CMD}'
  Call StartTrayAsUser
SectionEnd

Section /o "관리 서버 (관리자 페이지)" SecServer
  DetailPrint "관리 서버를 설치하는 중..."
  WriteRegStr HKLM "${UNINST_KEY}" "ServerInstalled" "1"   ; 등록에 실패해도 다음 업그레이드에서 다시 선택되도록
  nsExec::ExecToLog '${SRV} install-task'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "관리 서버 등록에 실패했습니다 (코드 $0).$\r$\n자세한 원인은 설치 화면의 '자세히 보기'에 있습니다.$\r$\n관리자 명령 프롬프트에서 다음을 실행하세요:$\r$\n$\"$INSTDIR\python\python.exe$\" $\"$INSTDIR\agent\server.py$\" install-task" /SD IDOK
  ${Else}
    DetailPrint "이 PC의 에이전트를 관리 서버에 등록하는 중..."
    nsExec::ExecToLog '${PY} register --retry 10'
    Pop $0
    WriteINIStr "$SMPROGRAMS\${APP}\관리자 페이지.url" "InternetShortcut" "URL" "${ADMIN_URL}"
    WriteINIStr "$SMPROGRAMS\${APP}\관리자 페이지.url" "InternetShortcut" "IconFile" "$INSTDIR\icons\app.ico"
    WriteINIStr "$SMPROGRAMS\${APP}\관리자 페이지.url" "InternetShortcut" "IconIndex" "0"
    ; 일반 사용자 권한 브라우저로 관리자 페이지 열기 (처음이면 계정 만들기 화면)
    ${IfNot} ${Silent}
      Exec '"$WINDIR\explorer.exe" "${ADMIN_URL}"'
    ${EndIf}
  ${EndIf}
SectionEnd

Section /o "바탕 화면 바로 가기" SecDesktop
  ; 공용 바탕 화면은 일부 환경에서 보이지 않아 설치한 사용자의 바탕 화면에 만듭니다
  SetShellVarContext current
  CreateShortCut "$DESKTOP\${APP} 보안 진단.lnk" "$INSTDIR\scan.cmd" "" "$INSTDIR\icons\app.ico" 0
  ${If} ${SectionIsSelected} ${SecServer}
    WriteINIStr "$DESKTOP\SecurePC 관리자 페이지.url" "InternetShortcut" "URL" "${ADMIN_URL}"
    WriteINIStr "$DESKTOP\SecurePC 관리자 페이지.url" "InternetShortcut" "IconFile" "$INSTDIR\icons\app.ico"
    WriteINIStr "$DESKTOP\SecurePC 관리자 페이지.url" "InternetShortcut" "IconIndex" "0"
  ${EndIf}
  SetShellVarContext all
SectionEnd

Section "-마무리"
  ; 관리 서버를 선택하지 않았다면 이전 서버 등록을 지우고, 서버 동기화는 다시 켭니다
  ${IfNot} ${SectionIsSelected} ${SecServer}
    nsExec::Exec '${SRV} uninstall-task'
    Pop $0
    Delete "$SMPROGRAMS\${APP}\관리자 페이지.url"
    DeleteRegValue HKLM "${UNINST_KEY}" "ServerInstalled"
  ${EndIf}
  nsExec::Exec 'schtasks /Change /TN "\SecurePC\ServerSync" /ENABLE'
  Pop $0
SectionEnd

; 이전에 관리 서버를 설치했다면 업그레이드할 때도 기본 선택 (섹션 정의 뒤에 있어야 함)
Function RestoreServerChoice
  ReadRegStr $0 HKLM "${UNINST_KEY}" "ServerInstalled"
  ${If} $0 != "1"
    ReadRegStr $0 HKLM "${WSA_UNINST_KEY}" "ServerInstalled"   ; 0.4.0 이하(WinSecAgent)
  ${EndIf}
  ${If} $0 == "1"
    SectionSetFlags ${SecServer} ${SF_SELECTED}
  ${EndIf}
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "진단 에이전트와 실행에 필요한 Python 런타임(내장)을 설치합니다."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecTask} "작업 스케줄러에 등록해 매일 09:00에 자동 진단합니다. PC가 꺼져 있었다면 켜진 뒤 실행합니다."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecTray} "작업 표시줄 알림 영역에 아이콘을 띄워 현재 점수, 점수 이력 대시보드, 진단 완료 알림을 보여 줍니다."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecServer} "여러 PC의 진단 결과를 모아 보는 관리자 웹 페이지(http://127.0.0.1:8470)를 이 PC에 설치하고, 이 PC를 첫 단말로 등록합니다."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "바탕 화면에 '보안 진단' 바로 가기를 만듭니다. 관리 서버를 함께 설치하면 관리자 페이지 바로 가기도 만듭니다."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  !insertmacro StopTasks
  nsExec::ExecToLog '${SRV} uninstall-task'
  Pop $0
  !insertmacro CloseTray
  DeleteRegValue HKLM "${RUN_KEY}" "SecurePCTray"
  DetailPrint "자동 진단 등록 해제 중..."
  nsExec::ExecToLog '${PY} uninstall'
  Pop $0
  RMDir /r "$INSTDIR\python"
  RMDir /r "$INSTDIR\agent"
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\icons"
  Delete "$INSTDIR\scan.cmd"
  Delete "$INSTDIR\status.cmd"
  Delete "$INSTDIR\SecurePC.cmd"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\SecurePC Tray.lnk"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  RMDir /r "$SMPROGRAMS\${APP}"
  Delete "$DESKTOP\${APP} 보안 진단.lnk"
  SetShellVarContext current
  Delete "$DESKTOP\${APP} 보안 진단.lnk"
  Delete "$DESKTOP\SecurePC 관리자 페이지.url"
  SetShellVarContext all
  DeleteRegKey HKLM "${UNINST_KEY}"
  MessageBox MB_YESNO|MB_ICONQUESTION "저장된 진단 보고서, 로그, 관리 서버 DB도 삭제할까요?$\r$\n($APPDATA\${APP})" /SD IDNO IDNO keep
    RMDir /r "$APPDATA\${APP}"
    RMDir /r "$APPDATA\WinSecAgent"   ; 0.4.0 이하에서 옮겨 오고 남은 원본
  keep:
SectionEnd
