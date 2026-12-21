; SecurePC 단독 제거 프로그램 (NSIS 3)
; 사용법: SecurePC-Uninstall.exe            (확인 창 표시)
;         SecurePC-Uninstall.exe /S         (화면 없이 제거, 보고서는 보존)
;         SecurePC-Uninstall.exe /S /PURGE  (화면 없이 제거, 보고서와 로그도 삭제)
Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef OUTFILE
  !define OUTFILE "..\dist\SecurePC-Uninstall-${VERSION}.exe"
!endif
!define APP "SecurePC"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP}"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "WinMessages.nsh"
!include "FileFunc.nsh"
!include "migrate_wsa.nsh"

Name "SecurePC 제거"
OutFile "${OUTFILE}"
RequestExecutionLevel admin
ShowInstDetails show
BrandingText "${APP} ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1042 "ProductName" "${APP}"
VIAddVersionKey /LANG=1042 "FileDescription" "${APP} 제거 프로그램"
VIAddVersionKey /LANG=1042 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1042 "LegalCopyright" "${APP}"

!define MUI_ICON "icons\app.ico"
!define MUI_FINISHPAGE_TITLE "SecurePC 제거 완료"
!define MUI_FINISHPAGE_TEXT "SecurePC 보안 진단 에이전트를 제거했습니다.$\r$\n$\r$\n자동 진단 작업, 트레이 아이콘, 시작 메뉴와 바탕 화면 바로 가기를 모두 정리했습니다."
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "Korean"

Var TargetDir
Var Purge

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "64비트 Windows에서만 실행할 수 있습니다." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  StrCpy $Purge 0
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/PURGE" $1
  ${IfNot} ${Errors}
    StrCpy $Purge 1
  ${EndIf}

  !insertmacro FindWinSecAgent   ; 0.4.0 이하(WinSecAgent)만 설치된 PC도 제거할 수 있게
  ReadRegStr $TargetDir HKLM "${UNINST_KEY}" "InstallLocation"
  ${If} $TargetDir == ""
    StrCpy $TargetDir "$PROGRAMFILES64\${APP}"
  ${EndIf}
  ${IfNot} ${FileExists} "$TargetDir\agent\agent.py"
  ${AndIfNot} ${FileExists} "$TargetDir\uninstall.exe"
    ReadRegStr $0 HKLM "${UNINST_KEY}" "DisplayName"
    ${If} $0 == ""
    ${AndIf} $WsaDir == ""
      MessageBox MB_ICONINFORMATION "SecurePC가 설치되어 있지 않습니다." /SD IDOK
      SetErrorLevel 2
      Quit
    ${EndIf}
  ${EndIf}

  ${IfNot} ${Silent}
    MessageBox MB_YESNO|MB_ICONQUESTION "SecurePC 보안 진단 에이전트를 제거할까요?$\r$\n(설치 위치: $TargetDir)" IDYES +2
    Quit
    MessageBox MB_YESNO|MB_ICONQUESTION "저장된 진단 보고서, 점수 이력, 로그도 삭제할까요?$\r$\n($APPDATA\${APP})$\r$\n$\r$\n'아니요'를 누르면 보고서는 남겨 둡니다." IDNO +2
    StrCpy $Purge 1
  ${EndIf}
FunctionEnd

Section "Remove"
  DetailPrint "설치 위치: $TargetDir"

  ; 1. 설치된 제거 프로그램을 화면 없이 실행 (_? : 끝날 때까지 기다림)
  ${If} ${FileExists} "$TargetDir\uninstall.exe"
    DetailPrint "설치된 제거 프로그램 실행 중..."
    ExecWait '"$TargetDir\uninstall.exe" /S _?=$TargetDir' $0
    DetailPrint "  결과 코드: $0"
  ${EndIf}

  ; 2. 남은 것 정리 (설치가 손상된 경우에도 동작)
  DetailPrint "트레이 아이콘 종료 중..."
  FindWindow $0 "SecurePCTrayWnd" ""
  ${If} $0 <> 0
    SendMessage $0 ${WM_CLOSE} 0 0
    Sleep 800
  ${EndIf}
  nsExec::Exec 'powershell -NoProfile -Command "Get-Process python,pythonw -ErrorAction SilentlyContinue | Where-Object { $$_.Path -like \"$TargetDir\*\" } | Stop-Process -Force"'
  Pop $0

  DetailPrint "자동 진단 작업 삭제 중..."
  nsExec::Exec 'schtasks /End /TN "\SecurePC\Server"'
  Pop $0
  nsExec::Exec 'schtasks /Delete /TN "\SecurePC\Server" /F'
  Pop $0
  nsExec::Exec 'schtasks /Delete /TN "\SecurePC\ServerSync" /F'
  Pop $0
  nsExec::Exec 'schtasks /Delete /TN "\SecurePC\DailyScan" /F'
  Pop $0
  nsExec::Exec 'powershell -NoProfile -Command "$$s=New-Object -ComObject Schedule.Service; $$s.Connect(); try { $$s.GetFolder(\"\\\").DeleteFolder(\"SecurePC\",0) } catch {}"'
  Pop $0

  DeleteRegValue HKLM "${RUN_KEY}" "SecurePCTray"

  ${If} ${FileExists} "$TargetDir\agent\agent.py"
  ${OrIf} ${FileExists} "$TargetDir\uninstall.exe"
    DetailPrint "프로그램 파일 삭제 중..."
    RMDir /r "$TargetDir\python"
    RMDir /r "$TargetDir\agent"
    RMDir /r "$TargetDir\app"
    RMDir /r "$TargetDir\icons"
    Delete "$TargetDir\scan.cmd"
    Delete "$TargetDir\status.cmd"
    Delete "$TargetDir\SecurePC.cmd"
    Delete "$TargetDir\README.md"
    Delete "$TargetDir\SecurePC Tray.lnk"
    Delete "$TargetDir\uninstall.exe"
    RMDir "$TargetDir"
  ${EndIf}

  DetailPrint "바로 가기 삭제 중..."
  RMDir /r "$SMPROGRAMS\${APP}"
  Delete "$DESKTOP\${APP} 보안 진단.lnk"
  SetShellVarContext current
  Delete "$DESKTOP\${APP} 보안 진단.lnk"
  Delete "$DESKTOP\SecurePC 관리자 페이지.url"
  SetShellVarContext all
  DeleteRegKey HKLM "${UNINST_KEY}"

  ; 3. 0.4.0 이하(WinSecAgent) 설치가 남아 있으면 함께 정리
  ${If} $WsaDir != ""
    !insertmacro StopWinSecAgent
    !insertmacro RemoveWinSecAgent
  ${EndIf}

  ${If} $Purge == 1
    DetailPrint "보고서와 로그 삭제 중..."
    RMDir /r "$APPDATA\${APP}"
    RMDir /r "$APPDATA\WinSecAgent"
  ${Else}
    DetailPrint "보고서는 남겨 둡니다: $APPDATA\${APP}"
  ${EndIf}

  ${If} ${FileExists} "$TargetDir\agent\agent.py"
    DetailPrint "※ 일부 파일을 삭제하지 못했습니다. PC를 다시 시작한 뒤 다시 실행하세요."
    SetErrorLevel 1
  ${Else}
    DetailPrint "제거 완료"
  ${EndIf}
SectionEnd
