# WinSecAgent: Windows PC 보안 진단 에이전트

Windows PC의 보안 설정을 **읽기 전용**으로 점검하고, 점수와 조치 방법이 담긴 HTML/JSON 보고서를 만듭니다.
설치하면 작업 스케줄러에 등록되어 **매일 자동으로 진단**합니다. 시스템 설정은 바꾸지 않습니다.

## 설치

1. `dist\WinSecAgent-Setup-0.3.1.exe`를 실행합니다 (관리자 권한 필요, 64비트 Windows 10/11).
2. 구성 요소를 선택합니다.
   - 에이전트 (필수): 진단 코드와 내장 Python 런타임. 대상 PC에 Python을 따로 설치할 필요가 없습니다.
   - 매일 자동 진단 (기본 선택): 매일 09:00에 SYSTEM 권한으로 실행합니다. PC가 꺼져 있었다면 켜진 뒤 실행합니다.
   - 트레이 아이콘 (기본 선택): 로그인하면 작업 표시줄 알림 영역에 자동으로 뜹니다.
   - 바탕 화면 바로 가기 (선택): 설치한 사용자의 바탕 화면에 만듭니다.
3. 마지막 화면에서 "지금 보안 진단 실행"을 선택하면 바로 첫 진단을 합니다.

설치 위치:

| 항목 | 경로 |
|---|---|
| 프로그램 | `C:\Program Files\WinSecAgent` |
| 보고서 | `C:\ProgramData\WinSecAgent\reports` (최근 30회 보관, `latest.html`이 최신) |
| 로그 | `C:\ProgramData\WinSecAgent\agent.log` |
| 시작 메뉴 | WinSecAgent > 지금 보안 진단 / 진단 현황 대시보드 / 최근 진단 보고서 / 보고서 폴더 / 자동 진단 상태 / 트레이 아이콘 실행 / 제거 |
| 자동 진단 작업 | 작업 스케줄러 > `\WinSecAgent\DailyScan` |

## 제거

다음 중 하나로 제거합니다.

- **단독 제거 프로그램** `WinSecAgent-Uninstall-0.3.1.exe` 실행 (설치 파일과 함께 배포)
- 시작 메뉴 > WinSecAgent > **WinSecAgent 제거**
- 설정 > 앱 > 설치된 앱 > **WinSecAgent 보안 진단 에이전트** > 제거

단독 제거 프로그램은 레지스트리에서 설치 위치를 찾아 아래 항목을 모두 정리합니다. 설치가 일부 손상되어 `uninstall.exe`가 없어도 동작합니다.
- 프로그램 파일
- 자동 진단 작업
- 트레이 아이콘과 자동 실행 등록
- 시작 메뉴와 바탕 화면 바로 가기

```
WinSecAgent-Uninstall-0.3.1.exe              # 확인 창 표시 (보고서 삭제 여부를 묻습니다)
WinSecAgent-Uninstall-0.3.1.exe /S           # 화면 없이 제거, 보고서는 보존
WinSecAgent-Uninstall-0.3.1.exe /S /PURGE    # 화면 없이 제거, 보고서·이력·로그까지 삭제
```

종료 코드: 0은 성공, 1은 일부 파일이 남음(재부팅 후 다시 실행), 2는 설치되어 있지 않음입니다.

### 여러 PC에 배포 (무인 설치)

```
WinSecAgent-Setup-0.3.1.exe /S
```

`/S`로 실행하면 기본 구성 요소(에이전트, 매일 자동 진단)가 화면 없이 설치됩니다. GPO 시작 스크립트, Intune, SCCM 등으로 배포할 수 있습니다.
일괄 제거는 위의 `WinSecAgent-Uninstall-0.3.1.exe /S`를 사용합니다.

### 서명 관련

설치 파일에 코드 서명이 없어서 처음 실행할 때 SmartScreen이 "Windows의 PC 보호" 경고를 띄웁니다.
"추가 정보 > 실행"을 누르면 진행됩니다. 조직에 배포하려면 회사 코드 서명 인증서로 서명하세요 (`signtool sign /fd SHA256 /a ...`).

## 트레이 아이콘과 대시보드

작업 표시줄 오른쪽 아래 알림 영역에 점수 게이지 아이콘이 상주합니다. 게이지 색으로 상태를 표시합니다.

| 게이지 | 상태 |
|---|---|
| 초록 | 취약·주의 항목 없음, 75점 이상 |
| 주황 | 주의 항목이 있거나 75점 미만 |
| 빨강 | 취약 항목 있음 |
| 회색 | 아직 진단 결과 없음 |

- **마우스를 올리면**: 현재 점수, 등급, 취약·주의 개수, 마지막 진단 시각
- **클릭하면 나오는 메뉴**: 점수와 이전 대비 변화, 진단 현황 대시보드, 최근 상세 보고서, 지금 진단(관리자 권한), 보고서 폴더
  - 트레이 아이콘은 에이전트와 함께 항상 실행되므로 메뉴에 종료 항목이 없습니다. 제거하면 함께 종료됩니다.
- **더블클릭**: 대시보드 열기
- **알림**: 자동 또는 수동 진단이 끝나면 점수와 이전 대비 변화를 풍선 알림으로 보여 줍니다. 새로 취약해진 항목이 있거나 점수가 내려가면 경고 알림으로 표시합니다.

**진단 현황 대시보드**(`reports\dashboard.html`)에는 다음 내용이 나옵니다.
- 현재 점수와 이전 진단 대비 변화
- 새로 생긴 취약 항목과 해결된 항목
- 점수 추이 그래프 (최근 90회)
- 조치가 필요한 항목
- 진단 이력 표 (각 회차 보고서 링크 포함)

점수 이력은 `reports\history.json`에 최대 400회까지 보관합니다.

트레이는 일반 사용자 권한으로 실행되며 보고서 폴더를 30초마다 확인합니다. 오류가 나면 `%LOCALAPPDATA%\WinSecAgent\tray.log`에 기록합니다.

## 관리 서버 (관리자 페이지)

여러 PC의 진단 결과를 한곳에 모아 보는 웹 페이지입니다. 설치 파일의 **"관리 서버 (관리자 페이지)"** 구성 요소를 선택하면 이 PC에 함께 설치됩니다.

**처음 사용**
1. 설치가 끝나면 브라우저에서 `http://127.0.0.1:8470`이 열립니다. 시작 메뉴 > WinSecAgent > **관리자 페이지**로도 열 수 있습니다.
2. 처음 한 번 관리자 계정(비밀번호 10자 이상)을 만듭니다. 계정은 서버가 설치된 PC에서만 만들 수 있습니다.
3. 이 PC는 설치할 때 자동으로 첫 단말로 등록되고, 기존 진단 보고서(최대 30개)도 서버로 올라갑니다.

**화면**
- **대시보드**: 단말 수, 평균 점수, 취약 단말 수, 미접속 단말, 승인 대기, 평균 점수 추이(30일), 등급 분포, 가장 많이 취약한 항목(누르면 해당 단말 목록), 최근 보고와 활동
- **단말**: 검색(PC 이름, 사용자, IP), 그룹·상태 필터, 점수순 정렬, CSV 내보내기(엑셀), 전체 진단 요청
- **단말 상세**: 점수 추이, 조치가 필요한 항목, 진단 이력과 상세 보고서, 원격 명령 결과
  - 관리: **지금 진단**, **진단 시각 변경**, 그룹 지정, 승인, 차단, 삭제
- **설정**: 등록 토큰, 자동 승인, 미접속 경고 기준, 비밀번호 변경, 감사 로그

**동작 방식**
- 에이전트는 진단이 끝나면 결과를 서버로 보냅니다. 또 5분마다(`\WinSecAgent\ServerSync` 작업) 서버에 접속해 원격 명령을 가져오고, 전송에 실패했던 보고서를 다시 보냅니다.
- 서버에서 PC로 접속하지 않으므로 PC 쪽에 포트를 열 필요가 없습니다.
- 원격 명령은 "지금 진단"과 "진단 시각 변경" 두 가지만 있습니다. 서버가 다른 명령을 보내도 에이전트는 실행하지 않습니다.
- 서버는 Windows 시작 시 SYSTEM 권한으로 자동 실행됩니다(`\WinSecAgent\Server` 작업). DB는 `C:\ProgramData\WinSecAgent\server\server.db`(SQLite)이며 SYSTEM과 관리자만 읽을 수 있습니다.
- 단말별 상세 보고서는 최근 30개를 보관하고, 그보다 오래된 진단은 점수와 취약 항목 요약만 남깁니다.

**보안**
- 관리자 비밀번호는 PBKDF2-SHA256(60만 회)로 저장합니다. 세션은 8시간 후 만료되고, 로그인을 5번 실패하면 5분간 잠깁니다.
- 모든 변경 요청에 CSRF 토큰과 Origin 검사를 적용하고, 관리자 작업은 감사 로그에 남깁니다.
- 단말 키는 PC마다 다르며, 서버에는 해시만 저장합니다. 유출이 의심되면 그 단말을 **차단**하면 됩니다.
- 기본은 이 PC에서만 접속할 수 있습니다(127.0.0.1). DNS 리바인딩을 막기 위해 Host가 `127.0.0.1`/`localhost`인 요청만 받습니다.

**다른 PC 연결하기** (테스트 이후)
1. 서버 PC에 HTTPS 인증서(PEM)를 준비하고 외부 접속용으로 다시 등록합니다. 다른 PC에는 HTTP로 열 수 없고, 에이전트도 HTTP 연결을 거부합니다.
   ```
   "C:\Program Files\WinSecAgent\python\python.exe" "C:\Program Files\WinSecAgent\agent\server.py" install-task --host 0.0.0.0 --cert C:\certs\server.pem --key C:\certs\server.key
   ```
2. 서버 PC의 Windows 방화벽에서 TCP 8470 인바운드를 허용합니다.
3. 대상 PC에 에이전트를 설치하고, 관리자 페이지 > 설정에 나오는 명령을 실행합니다.
   ```
   "C:\Program Files\WinSecAgent\WinSecAgent.cmd" register --server https://서버주소:8470 --token 등록토큰 [--ca 서버CA.pem]
   ```

**명령**
```
WinSecAgent register [--server URL] [--token 토큰]   # 서버에 등록 (같은 PC 서버면 옵션 생략 가능)
WinSecAgent poll                                     # 지금 서버와 동기화
WinSecAgent unregister                               # 서버 연결 해제
python server.py reset-admin                         # 관리자 비밀번호를 잊었을 때 (서버 PC에서 다시 계정 만들기)
python server.py token                               # 등록 토큰 확인
```

## 명령줄 사용

설치 폴더의 `WinSecAgent.cmd`를 관리자 명령 프롬프트에서 실행합니다.

```
WinSecAgent scan              # 지금 진단 (보고서를 브라우저로 열기)
WinSecAgent scan --offline    # 인터넷 조회 없이 진단 (.NET 최신 패치 확인 생략)
WinSecAgent scan --quiet      # 화면 출력 없이 진단 (자동 진단이 쓰는 방식)
WinSecAgent install --time 13:30   # 자동 진단 시각 변경
WinSecAgent uninstall         # 자동 진단 해제
WinSecAgent status            # 자동 진단 상태, 마지막 자동 실행 결과, 최근 점수 (관리자 권한에서 정확)
```

설치하지 않고 쓰려면: PC에 Python 3.9 이상을 설치하고 `run_as_admin.bat`을 실행합니다.

## 진단 항목 (28개)

| ID | 분류 | 항목 | 위험도 |
|---|---|---|---|
| ACC-01 | 계정 관리 | Guest 계정 비활성화 | 상 |
| ACC-02 | 계정 관리 | 기본 Administrator 계정 관리 | 중 |
| ACC-03 | 계정 관리 | 관리자 그룹 구성원 최소화 | 중 |
| ACC-04 | 계정 관리 | 최소 암호 길이 8자 이상 | 상 |
| ACC-05 | 계정 관리 | 암호 복잡성 사용 | 중 |
| ACC-06 | 계정 관리 | 계정 잠금 임계값 설정 | 상 |
| ACC-07 | 계정 관리 | 최대 암호 사용 기간 | 하 |
| UPD-01 | 패치 관리 | 최신 보안 업데이트 설치 (35일 이내) | 상 |
| UPD-02 | 패치 관리 | 지원되는 Windows 버전 사용 | 상 |
| SEC-01 | 보안 기능 | 백신 실시간 보호 (타사 백신 포함) | 상 |
| SEC-02 | 보안 기능 | Defender 패턴 및 변조 방지 | 중 |
| SEC-03 | 보안 기능 | 방화벽 (Windows 방화벽 모든 프로필 또는 타사 방화벽) | 상 |
| SEC-04 | 보안 기능 | UAC 사용 | 상 |
| SEC-05 | 보안 기능 | BitLocker 시스템 드라이브 암호화 | 중 |
| SEC-06 | 보안 기능 | SmartScreen 사용 | 하 |
| SEC-07 | 보안 기능 | Secure Boot | 중 |
| NET-01 | 네트워크 | SMBv1 비활성화 | 상 |
| NET-02 | 네트워크 | 원격 데스크톱(RDP) 보안 | 상 |
| NET-03 | 네트워크 | 외부 노출 서비스 포트 | 중 |
| NET-04 | 네트워크 | 공유 폴더 및 Everyone 권한 | 중 |
| SYS-01 | 시스템 설정 | 화면 잠금 (10분 이하) | 중 |
| SYS-02 | 시스템 설정 | 이동식 미디어 자동 실행 차단 | 하 |
| SYS-03 | 소프트웨어 | 지원 종료·취약 버전 소프트웨어 | 중 |
| WEB-01 | 웹 서버 | IIS 사용 현황 (설치, 실행, 외부 노출, 기타 웹/WAS 서비스) | 중 |
| WEB-02 | 웹 서버 | IIS 보안 구성 (디렉터리 검색, LocalSystem 앱 풀, HTTP 전용, WebDAV, CLR v2.0) | 상 |
| DOT-01 | .NET | .NET 런타임 지원 종료 여부 | 상 |
| DOT-02 | .NET | .NET 런타임 최신 보안 패치 (누락된 CVE 목록) | 상 |
| DOT-03 | .NET | .NET Framework 버전 | 중 |

보고서의 **웹 서버 및 .NET 현황** 섹션에는 다음 내용이 나옵니다.
- IIS 사이트: 바인딩, 앱 풀, 실제 경로
- 응용 프로그램 풀: .NET CLR 버전, 실행 ID
- ASP.NET Core 호스팅 모듈
- Apache, Tomcat, nginx 등 다른 웹 서비스
- 설치된 .NET 런타임과 .NET Framework 버전

### .NET 취약점 확인 방식 (DOT-01, DOT-02)

- `C:\Program Files\dotnet\shared`의 런타임(.NET, ASP.NET Core, Windows Desktop)을 채널(예: 10.0)별로 찾습니다. dotnet CLI가 없어도 동작합니다.
- Microsoft가 공개하는 릴리스 메타데이터(`builds.dotnet.microsoft.com`, 접속이 안 되면 GitHub `dotnet/core` 미러)를 받아서, 설치된 버전보다 새로운 **보안 릴리스**와 그 릴리스에서 수정된 **CVE 목록**을 보여 줍니다.
  - CVE 목록은 릴리스 단위입니다. 그래서 ASP.NET Core 전용 취약점이 .NET 런타임 행에 함께 표시될 수 있습니다.
- 인터넷에 연결할 수 없으면 DOT-01은 내장된 지원 종료일 표로 판단하고, DOT-02는 "점검 불가"로 표시됩니다.
- 앱 폴더에 런타임을 내장한 **자체 포함(self-contained)** 앱은 찾지 못합니다.

## 자동 진단 (SYSTEM 권한) 동작

- 작업 스케줄러가 SYSTEM 계정으로 실행합니다. 그래서 로그인하지 않은 상태에서도 진단합니다.
- 화면 잠금, 자동 실행 같은 **사용자별 설정**은 그 시점에 로그인한 사용자 기준으로 읽습니다. 로그인한 사용자가 없으면 "해당 없음"으로 표시됩니다.
- 보고서에는 실행 계정과 "사용자 설정 기준" 계정이 표시됩니다.

## 점수 계산

- 위험도별 가중치: 상 3, 중 2, 하 1
- 양호는 가중치의 100%, 주의는 50%, 취약은 0%를 얻습니다. 해당 없음과 점검 불가는 계산에서 뺍니다.
- 등급: A 90점 이상, B 75점 이상, C 60점 이상, D 40점 이상, F 40점 미만. 위험도 상 항목이 하나라도 취약하면 최고 C입니다.

## 설치 파일 빌드

```
python build_installer.py
```

필요한 것은 Python 3.9 이상과 NSIS(`makensis`)입니다. Windows에서는 nsis.sourceforge.io에서 설치하고, Ubuntu에서는 `apt install nsis`로 설치합니다.
NuGet에서 Windows용 Python 3.12(x64)를 받아 내장하고 `dist\WinSecAgent-Setup-<버전>.exe`를 만듭니다. 버전은 `agent.py`의 `VERSION` 값을 따릅니다.

## 구조

```
agent.py            진입점: scan / install / uninstall / status / register / poll, 점수 이력
client.py           에이전트 ↔ 관리 서버 통신 (등록, 결과 전송, 원격 명령)
server.py           관리 서버와 관리자 웹 페이지 (표준 라이브러리 http.server + SQLite)
tray.py             트레이 아이콘 (Win32 API, ctypes)
collector.py        정보 수집: PowerShell, 레지스트리, secedit, .NET 폴더, 릴리스 정보 다운로드
checks.py           진단 항목, 판정 기준, 점수 계산
report.py           HTML 보고서 (단일 파일)
installer/          NSIS 설치(installer.nsi)·제거(uninstaller.nsi) 스크립트와 실행용 .cmd
installer/icons/    아이콘 (.ico). make_icons.py로 다시 만들 수 있습니다
build_installer.py  설치 파일 빌드
tests/              Windows 없이 실행하는 오프라인 테스트
```

새 항목은 `checks.py`에 `@check(...)`를 붙인 함수를 추가하면 자동으로 실행됩니다.

## 테스트

```
python -m unittest discover -s tests -v
```

## 알려진 제한

- Windows 수명 주기 표, .NET 지원 종료일 표(오프라인용), 취약 버전 목록은 2026년 12월 기준입니다.
- IIS 세부 정보(사이트, 앱 풀)를 읽으려면 관리자 권한이 필요합니다. 자동 진단은 SYSTEM으로 실행되므로 문제없습니다.
- 업데이트 날짜는 `Get-HotFix` 기준입니다. 대기 포트 점검은 방화벽 규칙을 고려하지 않습니다.
- 보고서 폴더는 PC 사용자가 읽을 수 있습니다 (ProgramData 기본 권한). 보고서에는 PC 구성 정보가 들어 있습니다.
