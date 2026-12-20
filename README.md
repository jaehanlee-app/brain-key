# Brain Key · 로컬 시험판

중앙 서버가 값을 암호화해 저장한다. 등록한 클라이언트 인증서와 명시적으로 허가한 변수 이름이 모두 일치해야 값을 전달한다. 서버 관리자는 운영체제의 저장소 소유자다. 같은 사용자 계정에서 실행하는 다른 프로그램과 관리자를 분리하지 않는다. 아직 실제 열쇠를 이관하지 않는다.

## 다시 시험하기

macOS와 Python 3.14 기준이다. 저장소 루트에서 실행한다.

    python3.14 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python -m unittest -v
    ./bk --help

시험은 임시 폴더에 가짜 열쇠와 인증서를 만들고 루프백에서 통신 후 정리한다. 기본 저장소와 키체인은 쓰지 않는다.

## 수동 연습

다음은 같은 맥에서 서버와 클라이언트를 다른 폴더로 분리하는 예다. 처음에 복구 암호를 16자 이상으로 정해 별도 보관한다. add에는 실제 자격증명 대신 연습용 문자열만 입력한다.

    ./bk --home ~/bk-demo-server init
    ./bk --home ~/bk-demo-server identity --host 127.0.0.1
    ./bk --home ~/bk-demo-client identity
    cp ~/bk-demo-server/server.pem ~/bk-demo-client/trusted-server.pem
    ./bk --home ~/bk-demo-server enroll demo ~/bk-demo-client/client.pem
    ./bk --home ~/bk-demo-server add DEMO_API_KEY
    ./bk --home ~/bk-demo-server grant demo DEMO_API_KEY
    ./bk --home ~/bk-demo-server serve --host 127.0.0.1

변수 이름은 영문 대문자로 시작하며 대문자, 숫자, 밑줄만 쓴다. 허용 접미사는 _KEY, _TOKEN, _SECRET, _PASSWORD, _ID, _PW이며 런타임 제어용 접두사는 제한한다.

다른 터미널에서 같은 폴더로 이동한 뒤 아래 명령을 실행한다. 출력은 값의 존재 여부뿐이다.

    ./bk --home ~/bk-demo-client run --host 127.0.0.1 --key DEMO_API_KEY -- /usr/bin/python3 -c 'import os; print(bool(os.getenv("DEMO_API_KEY")))'
    ./bk --home ~/bk-demo-server audit
    ./bk --home ~/bk-demo-server disable demo

run을 다시 실행하면 거부되어야 한다. 서버는 Ctrl+C로 종료한다.

## 관리와 복구

- 기본 홈은 ~/.brain-key다. 실제 서버와 클라이언트는 각자 identity로 키를 만든다. 기기 사이에 공개 인증서(.pem)만 전달한다. 개인키(.key)는 해당 기기에만 0600으로 보관한다. 인증서는 365일 유효하다. 다른 신뢰 경로로 identity 출력과 openssl x509 -in 파일.pem -noout -fingerprint -sha256 결과를 대조한다.
- 다른 기기 시험 시 서버의 실제 Tailscale IPv4로 서버 인증서를 생성한다. serve와 run에도 같은 IP를 쓴다. TCP 8743은 시험 기기에만 허용한다. 주소 범위 검사만으로 Tailscale 소속을 보장할 수 없다. 신규 enroll 후 서버 재시작이 필요하다. devices로 등록 상태와 허용 목록을 본다.
- add와 rotate의 --expiry YYYY-MM-DD는 서버 현지 날짜 기준으로 사용이 중단되는 첫날이다. 생략하면 교체 때 기존 기한을 유지한다. expiry는 기한순 목록, audit은 최근 기록 100줄(UTC)이다. TLS 단계에서 거부된 연결은 DB에 기록하지 않는다.
- deny 기기 이름은 개별 권한을 제거한다. disable 기기는 해당 인증서를 차단한다. revoke 이름은 내부에서 항목과 권한을 삭제한다. 이미 전달된 값은 회수할 수 없으며 공급자 쪽 폐기와 교체가 따로 필요하다.
- backup 새파일.db는 암호화된 열쇠와 기록을 내보내며 기기와 권한은 제거한다. 파일은 별도로 보관한다. 복구 시 새 0700 폴더에 vault.db로 복사(0600)하고 복구 암호로 연다. 서버 인증서 재생성, 신뢰 확인, 기기 재등록과 재허가가 필요하다. 백업 후 폐기된 열쇠가 포함될 수 있으므로 권한 부여 전 목록을 대조한다.
- macOS에서 선택 명령 keychain은 복구 암호로 풀어낸 마스터 키를 로그인 키체인에 저장한다. 이후 serve/add/rotate에 --keychain 사용 가능. 키체인 연동은 아직 실기 검증 전이다. 복구 암호는 계속 보관한다.

## 운영 전 한계

SQLite에 값은 AES-GCM으로 암호화하며 마스터 키는 scrypt로 복구 암호에서 도출한 키로 감싼다. 이름·기한·기기·권한·감사 기록은 평문이다. DB 쓰기 권한자는 정책을 바꿀 수 있다. 서버를 별도 OS 계정으로 격리해야 한다.

클라이언트는 허가된 값을 복호화된 상태로 받아 임의의 자식 프로그램에 공급할 수 있다. 신뢰하는 기기와 프로그램에서만 사용한다. 자식 프로그램의 출력·로그는 차단하지 않는다. 직원별 격리, 온라인 발급처 연동, 오프라인 캐시, 자동 실행 및 자동 만료 알림은 미구현이다. 기기 분실 시 해당 기기 권한을 끊고 제공처에서 노출 가능 키를 교체한다.
