; 0.4.0 이하(이전 이름 WinSecAgent) 설치를 찾아 정리합니다.
; 0.5.0에서 이름이 SecurePC로 바뀌어 설치 폴더, 레지스트리, 작업 스케줄러, 데이터 폴더가 모두 달라졌습니다.
; installer.nsi와 uninstaller.nsi가 함께 씁니다. ($0을 덮어씁니다)
!define WSA_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\WinSecAgent"
!define WSA_RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

Var WsaDir   ; 이전 설치 폴더 ("" = 이전 설치 없음)

; $WsaDir에 이전 설치 폴더를 넣습니다
!macro FindWinSecAgent
  ReadRegStr $WsaDir HKLM "${WSA_UNINST_KEY}" "InstallLocation"
  ${If} $WsaDir == ""
    StrCpy $WsaDir "$PROGRAMFILES64\WinSecAgent"
  ${EndIf}
  ${IfNot} ${FileExists} "$WsaDir\agent\agent.py"
  ${AndIfNot} ${FileExists} "$WsaDir\uninstall.exe"
    ReadRegStr $0 HKLM "${WSA_UNINST_KEY}" "DisplayName"
    ${If} $0 == ""
      StrCpy $WsaDir ""
    ${EndIf}
  ${EndIf}
!macroend

; 이전 버전의 작업, 트레이, 프로세스를 멈춥니다 (데이터를 복사하기 전에 관리 서버 DB가 닫히도록)
!macro StopWinSecAgent
  DetailPrint "이전 버전(WinSecAgent) 중지 중..."
  nsExec::Exec 'schtasks /Change /TN "\WinSecAgent\Server" /DISABLE'
  Pop $0
  nsExec::Exec 'schtasks /End /TN "\WinSecAgent\Server"'
  Pop $0
  nsExec::Exec 'schtasks /Change /TN "\WinSecAgent\ServerSync" /DISABLE'
  Pop $0
  nsExec::Exec 'schtasks /Change /TN "\WinSecAgent\DailyScan" /DISABLE'
  Pop $0
  FindWindow $0 "WinSecAgentTrayWnd" ""
  ${If} $0 <> 0
    SendMessage $0 ${WM_CLOSE} 0 0
    Sleep 800
  ${EndIf}
  nsExec::Exec 'powershell -NoProfile -Command "Get-Process python,pythonw -ErrorAction SilentlyContinue | Where-Object { $$_.Path -like \"$WsaDir\*\" } | Stop-Process -Force"'
  Pop $0
  Sleep 1000
!macroend

; 이전 데이터(보고서, 점수 이력, 단말 등록 정보, 관리 서버 DB)를 새 데이터 폴더로 복사합니다.
; 새 폴더가 이미 있으면(재설치) 덮어쓰지 않습니다. 원본 폴더는 지우지 않고 남겨 둡니다.
!macro CopyWinSecAgentData
  ${If} ${FileExists} "$APPDATA\WinSecAgent\*.*"
  ${AndIfNot} ${FileExists} "$APPDATA\${APP}\*.*"
    DetailPrint "이전 버전의 보고서와 설정을 $APPDATA\${APP}(으)로 옮기는 중..."
    CreateDirectory "$APPDATA\${APP}"
    CopyFiles /SILENT "$APPDATA\WinSecAgent\*.*" "$APPDATA\${APP}"
    ; 복사한 파일은 새 폴더의 권한을 물려받으므로, 단말 키와 서버 DB 폴더를 SYSTEM과 관리자 전용으로 다시 잠급니다
    nsExec::Exec 'icacls "$APPDATA\${APP}\config" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /T /Q'
    Pop $0
    nsExec::Exec 'icacls "$APPDATA\${APP}\server" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /T /Q'
    Pop $0
  ${EndIf}
!macroend

; 이전 설치의 프로그램 파일, 작업, 바로 가기, 레지스트리를 지웁니다 (데이터 폴더는 남깁니다)
!macro RemoveWinSecAgent
  DetailPrint "이전 버전(WinSecAgent) 제거 중: $WsaDir"
  nsExec::Exec 'schtasks /Delete /TN "\WinSecAgent\Server" /F'
  Pop $0
  nsExec::Exec 'schtasks /Delete /TN "\WinSecAgent\ServerSync" /F'
  Pop $0
  nsExec::Exec 'schtasks /Delete /TN "\WinSecAgent\DailyScan" /F'
  Pop $0
  nsExec::Exec 'powershell -NoProfile -Command "$$s=New-Object -ComObject Schedule.Service; $$s.Connect(); try { $$s.GetFolder(\"\\\").DeleteFolder(\"WinSecAgent\",0) } catch {}"'
  Pop $0
  DeleteRegValue HKLM "${WSA_RUN_KEY}" "WinSecAgentTray"
  ${If} $WsaDir != $INSTDIR
    RMDir /r "$WsaDir\python"
    RMDir /r "$WsaDir\agent"
    RMDir /r "$WsaDir\icons"
    Delete "$WsaDir\scan.cmd"
    Delete "$WsaDir\status.cmd"
    Delete "$WsaDir\WinSecAgent.cmd"
    Delete "$WsaDir\README.md"
    Delete "$WsaDir\WinSecAgent Tray.lnk"
    Delete "$WsaDir\uninstall.exe"
    RMDir "$WsaDir"
  ${EndIf}
  RMDir /r "$SMPROGRAMS\WinSecAgent"
  Delete "$DESKTOP\WinSecAgent 보안 진단.lnk"
  SetShellVarContext current
  Delete "$DESKTOP\WinSecAgent 보안 진단.lnk"
  Delete "$DESKTOP\WinSecAgent 관리자 페이지.url"
  SetShellVarContext all
  DeleteRegKey HKLM "${WSA_UNINST_KEY}"
!macroend
