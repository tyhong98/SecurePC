# 자동 업데이트 공개키

이 폴더의 `*.pem` 공개키가 모두 설치 파일과 업데이트 패키지(`update_keys.py`)에 들어갑니다.
단말은 이 공개키 중 하나로 서명된 업데이트만 설치합니다.

- 키 만들기: `python build_installer.py --gen-key D:\securepc-key` (공개키가 이 폴더에 생깁니다)
- **개인키(`securepc_signing_key.pem`)는 절대 이 폴더나 저장소에 넣지 마세요.**
