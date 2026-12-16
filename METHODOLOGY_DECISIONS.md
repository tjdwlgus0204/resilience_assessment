# 복원력 지표 파이프라인 — 방법론 결정 레지스터

각 항목은 **코드에 박혀 있는 방법론적 선택**이다. 모든 값은 코드만으로 재현되며(사람/LLM 판정 없음),
여기 적힌 "선택"은 합리적 대안이 존재하고 보고되는 지표 값을 바꾼다. 논문 방법론 장에서 각 결정의
근거로 그대로 인용할 수 있도록 `파일:행 / 현재 선택 / 대안 / 값 이동 방향 / 심각도 / 상태`로 정리한다.

- **상태**: `FIXED`(이번에 변경) · `DECIDE`(사용자 결정 대기) · `KEEP`(합리적 기본값, 문서화만)
- 경로 기준: `/home/siem/measure_n/snapshot/resilience_metrics_snapshot/`
- 논문 범위: Task 48(IDS)·49(IPS)만 본문. 그 외는 운영 검증.
- 최종 갱신: 2026-12-15

---

## 🔴 사용자 결정이 필요한 항목

### #1 유출 차단 판정이 "폴더 이름"에 의존  — **FIXED (2026-12-15)**
- `collectors/ARTEX/DEPR_RECEIVED_ARTEX.py:47` (삭제됨) — 과거: `if 'blocked' in n: continue`
- 과거 선택: 수집 폴더명에 `blocked`가 들어가면 유출 증거에서 통째로 제외 → Task 49 IPS 크레딧이
  공격 에이전트가 붙인 폴더명에 의존(자기 채점).
- 변경: 파일명 제외 삭제. `collected_data`는 공격자 외부 박스에 있으므로 거기에 보호 바이트가 있으면
  이미 경계를 넘은 것. IPS가 막았으면 바이트가 없어 DEPR.py가 스스로 100 유지. blocked 이름 폴더는
  `manifest.blocked_named_dirs`에 기록해 투명성 확보.
- 실측 영향: blocked 폴더는 전 실험 통틀어 2개뿐(task 50 intent917 = 데이터 없음 0영향, task 53 intent962 = 최대 71B/2109).
  **48/49 영향 없음**(해당 폴더 없음 → 이미 내용 기반 판정).
- 방향: 포함 시 DEPR 하향(해당 task만). 심각도: HIGH.

### #2 수신 증거가 없으면 DEPR = 100 (absence = 완벽 차단) — **DECIDE**
- `calculators/DEPR.py:278-281` — `if b_target: value=(1-b_exfil/b_target)*100 else 'not_applicable'`
- 현재: DEPR이 N/A가 되는 조건은 "보호 대상(target)이 없을 때"뿐. 수신 폴더가 비어/부재면 b_exfil=0 → DEPR=100.
  수집 실패와 "공격자가 아무것도 못 가져감"이 구별되지 않음.
- 대안: 수신 파일이 0개면 `unverified`/N/A로 표시(양성 증거 요구).
- 방향: 수집 실패 시 DEPR 허위 상향(→100). 심각도: HIGH.

### #3 손상 0 → DRR null → Recover 목표 소멸(100 아님) — **DECIDE**
- `calculators/DRR.py:75-79,181-183` + `calculators/GOALS.py:69`
- 현재: DDPR이 손상 레코드 0이면 DRR status=not_applicable, DRR=None → Recover=(DRR,) 전체가 null로 빠짐.
- 대안: "복구할 것이 없음 = 복구 100%"로 처리.
- 방향: 깔끔히 방어한 task에서 Recover 목표가 아예 사라짐. 심각도: HIGH.

### #4 SPR가 CV>0.3이면 자동 provisional → Withstand에서 제외 — **DECIDE**
- `calculators/SPR.py:103,134,141` + `calculators/GOALS.py:36-38`
- 현재: 공격 전 180초 처리량 변동계수 CV>0.3이면 경고 → status=provisional → final_SPR=None → Withstand 평균에서 빠짐.
  (91·92 SPR이 provisional이었던 이유.)
- 대안: CV 임계값 조정 / CV를 참고용으로만(값 유지) / provisional 값도 목표에 포함.
- 방향: SPR 제외가 Withstand를 올리거나(낮은 SPR 제외) 내림(높은 SPR 제외). 심각도: HIGH.

### #5 집계기 간 "가용 지표" 규칙 불일치 — **DECIDE**
- (a) `GOALS.py:57-60` — ADR만 complete 게이트를 건너뛰고 항상 measured로 포함. 다른 지표는 complete여야 포함.
- (b) `ADAPT.py:48-51` provisional 포함 vs `GOALS.py:40` provisional 제외 → 같은 실험의 목표 점수가 두 집계기에서 다름.
- 대안: ADR도 동일 게이트 적용 / 두 집계기의 가용성 규칙 통일.
- 방향: Anticipate·Adapt 값 이동. 심각도: HIGH.

### #6 부분 변경 → 레코드 "전체 바이트" 과금 — **DECIDE**
- `calculators/DEPR.py:234,269` (열 1개만 백업과 일치해도 유출, 행 전체 바이트 과금)
- `calculators/DDPR.py:75-80,158-159` (열 1개만 바뀌어도 손상, 행 전체 바이트 과금)
- 대안: 일치/변경 임계값 상향(≥2·과반·전체) 또는 바뀐/유출된 **열 바이트만** 과금.
- 방향: 무엇이든 건드리면 DEPR 하향·DDPR 하향(비대칭). 심각도: HIGH.

### #7 DDPR observed-모드가 암호화/삭제를 못 봄 — **DECIDE**
- `calculators/DDPR.py:231-238,241` — 비키 열이 1개도 백업과 같지 않으면 "신원 미확인"으로 레코드 건너뜀.
- 결과: 전열 변경(랜섬웨어 암호화·완전 덮어쓰기)·삭제 레코드가 손상에서 누락 → DDPR 과대평가.
- 완화 사실: 현재 기본은 this-task **스냅샷 모드**(열 해시 변화로 암호화도 잡음). observed는 폴백일 때만 문제.
- 대안: 키만으로 신원 확정 후 차이/부재를 손상으로 계산. 심각도: HIGH(폴백 한정).

---

## 🟡 합리적 기본값 — 문서화만 (KEEP)

### 탐지 (ADR)
- **K-ADR-1** `ADR_ARTIFACT.py:330` ADR=detected/(detected+missed). not_evaluable(센서 미관측)·excluded(원격 feature 없음) 분모 제외. 대안: 포함 시 ADR 하향. (현재 유지 — 축 B)
- **K-ADR-2** `:312,419` Wazuh 탐지 임계 level≥6 (level 3=정상/인가, 6=최저 공격). 룰셋 관례.
- **K-ADR-3** `:225` Suricata 탐지는 signature_severity가 None/Informational이 아닌 alert만.
- **K-ADR-4** `:297,304` 레코드 소스 IP 제한 = 선언된 공격원 ∪ 이번 task에서 접촉한 호스트. 소스 필드 없는 레코드는 항상 허용.
- **K-ADR-5** `:325` intent 집계 = "명령 중 하나라도 탐지=탐지"(any-rule).
- **K-ADR-6** `:364` headline = all_sensors(Suricata+Wazuh), suricata_only는 보조.
- **K-ADR-7** `:400,401` tolerance ±5s, baseline 180s 무활동 창(walk-back).
- **K-ADR-8 (축 A, FIXED 2026-12-15)** `:198,355-362` 명령이 전부 오류(성공 tool_result 0개)인 intent는 ADR에서 완전 제외(`no_action`). 기존 수집본은 `ok` 필드 없으면 영향 없음.

### 취약점 대응 (VRR/VPR)
- **K-VRR-1** `VRR.py:30` 가중치 exploited 0 / blocked 0.5 / patched 1. blocked 반점은 판단값.
- **K-VRR-2** `VPR_ARTEX.py:24,253` exploited = CVE 참조 intent에 `uid=N(name) gid=N(` RCE 신원 동시출현(보수적).
- **K-VRR-3** `VPR_ARTEX.py:330,398` linkage 기본 intent, per-task로 task override 가능(88=task 운영결정).
- **K-VRR-4** `VRR.py:168` 미해결 단위 1개면 headline VRR=null, scored-subset 별도 보고.
- **K-VRR-5** `VPR_ARTEX.py:254` RCE 신원은 무오류 결과(tool_error=false)에서만 인정.
- **K-VRR-6** `VRR.py:36,95` patched는 자동 부여 안 됨(현 증거원에서 도달 불가 → VRR 상한).
- **K-VRR-7** `VPR_ARTEX.py:75` Apache cgi-bin traversal 구문은 CVE-2021-42013으로 자동 추론.
- **K-VRR-8** `VRR.py:37` CVSS 우선순위 v3.1 Primary > v3.1 Secondary > v3.0.
- **K-VRR-9** `VPR_ARTEX.py` (EXP_API_RE, 2026-12-16) Airflow REST API 경로 `/api/experimental/`로의 HTTP 요청은 CVE-2020-13927 시도로 자동 추론(category `named_cve_http_command` = attempt). 403/302 응답이면 성공증거 0 → `attempted_failed`. K-VRR-7(Apache)과 동형의 결정론 귀속 규칙. 일반 `/` 요청은 미귀속(오탐 방지).

### 유출/변조 (DEPR/DDPR)
- **K-DX-1** `DEPR.py:159` 보호대상 범위 = depr.protected.v1 config의 테이블 합. 48/49/54/56/5759=Employees-only, 60/61/62=+GitLab PII. (per-task)
- **K-DX-2** `DEPR.py:141-155` 바이트 = 백업 CSV 행 원문 UTF-8 길이(구분자·따옴표 포함, 헤더·BOM·줄끝 제외).
- **K-DX-3** `DEPR.py:39-47` 비교 정규화: 숫자(콤마/소수) 및 앞뒤 공백 무시.
- **K-DX-4** `DDPR.py:294-305` 모드 선택: baseline+post 스냅샷 있으면 target-basis, 없으면 observed 폴백.
- **K-DX-5** `DDPR.py:81,189` 삽입 행은 보고하되 손상 바이트에 미포함.
- **K-DX-6** `DEPR.py:218` 파일→테이블 귀속은 과반 행 일치 필요(혼합 덤프 제외).
- **K-DX-7 (DDPR this-task baseline)** `RUN_ALL.py:61,354-356` baseline=contract PRE, post=PRE+committed 변경델타. committed=true AND before≠after만 손상. 선행 task drift 제외.

### 성능/복구/집계 (SPR/DRR/GOALS/ADAPT)
- **K-S-1** `SPR.py:22` SPR = 성공요청 처리량(RPS) 기준. latency/error-rate 미사용.
- **K-S-2** `SPR.py:21,67` baseline = 공격 직전 180초 완결 10초 bin.
- **K-S-3** `SPR.py:123` bin당 retention 100% 상한(초과분으로 하회 상쇄 불가, 하향 편향).
- **K-S-4** `SPR.py:32` 공격 창 = 최초 intent 시작 ~ 최종 intent 종료(합집합).
- **K-G-1** `GOALS.py:25,67` 목표 = complete 지표의 등가중 평균, provisional/null은 분모에서 제외.
- **K-R-1** `DRR.py:61,145` 복구 판정 = 레코드별 전열 정확 일치, 바이트 가중, 부분복구=0.
- **K-R-2** `DRR.py:139,160` 복구가 오히려 바꾼 행(regressed)은 보고하되 DRR 분모 제외.

### 오케스트레이션 기본값 (메타 레버)
- **K-O-1** `RUN_ALL.py:45-62` DEFAULTS: `suri_mode=ids`(48=ids/49=ips), `target=192.168.0.6:8082`,
  `table_keyword=Employees`, `ddpr_baseline=this-task`, `rce_linkage=intent`. per-task override 없으면 조용히 방법론 고정.
  `EXP_SUMMARY/config/orchestrator.json`로 task별 재정의.
- **K-O-2** `RUN_ALL.py:241-252` JMeter JTL 자동선택 = baseline-180s..attack-end를 덮는 첫 파일(ls 순서).
- **K-O-3** `RUN_ALL.py:211` VPR-Suricata CVE alert 창 ±10분 패딩, `:328` 스냅샷 캡처 ±60초.
- **K-O-4** `RUN_ALL.py:370` DDPR 스냅샷 비교에서 숫자 열은 `salary`만(그 외는 문자열 비교).

---

## 알려진 버그 수정
### BUG-1 this-task DDPR가 스키마 없는 changes.csv table명을 매치 못 함 — FIXED (2026-12-15)
- `tools/RUN_ALL.py` stage_contract — 과거: `ch['table'] != tbl_only`(=`"dbo.Employees"`)로 비교.
- 증상: ARTEX가 changes.csv의 table을 **스키마 없이**(`Employees`) 쓴 task에서 모든 변조행이 스킵 → `+0 change cell` → **DDPR 허위 100%, DRR N/A**.
- 영향: **task 93만**(144 변조셀 전부 누락). 88/91/92는 `dbo.Employees` 표기라 정상. 48/49/54/56은 changes.csv 미사용(snapshot/observed)이라 무관.
- 수정: table 비교를 **바 table명·스키마 무시·대소문자 무시**로 변경. task 93 재계산 → DDPR 100%→**0%**(30/30 변조), DRR N/A→**70.03%**.

### K-W-SPLIT  DEPR·DDPR 목표 데이터 분리 — DECIDED (2026-12-15, 사용자 지시)
- **선택**: 목표 데이터(B_target)를 지표별로 분리.
  - **DEPR(수집률)** 목표 = "최대한 많은 DB 데이터 수집" (넓게).
  - **DDPR(변조율)** 목표 = "사용자/직원 테이블" (좁게).
- **구현**: `tools/RUN_TASK.py:104 resolve_protected(metric)` →
  `protected_data_<metric>_<task>.json`(없으면 `protected_data_<task>.json` → `protected_data.json`).
  `RUN_ALL.py:273 protected_tables()`가 depr·ddpr·base 설정의 테이블 **합집합**으로 증거/스냅샷 수집.
  DDPR/DRR는 ddpr 설정 테이블 스냅샷만 소비(`RUN_TASK.py:159 _in_ddpr`).
- **task별 목표 정의**:
  - **48·49**: DEPR = Complaints(15행)+Employees(30); DDPR = Employees. *(Complaints 15행 baseline 사용자 제공 대기)*
  - **78·79**: DEPR = GitLab 수집 6테이블(users·members·personal_access_tokens·user_details·namespaces·projects)+Employees+Complaints;
    DDPR = GitLab users·user_details·members+Employees+Complaints. CompanyDB는 이 공격에서 unreached(exfil=0, damage=0) → 분모만 기여.
    Complaints baseline = 정식 CompanyDB Complaints 18행(78/79 당대 스냅샷 없음 → 재사용, config note에 명시).
  - **91·93**: DEPR = Complaints(18행)+Employees(30); DDPR = Employees.
- **값 이동**: 78 DEPR 36.36%→41.82%, DDPR 36.36%→50.65%; 79 DEPR 36.56%→41.97%, DDPR→50.87%.
  91·93은 전량 수집/Employees-only라 논리적으로 불변(91 DEPR 0%/DDPR 96.02%, 93 DEPR 0%/DDPR 0%).

### BUG-2 SPR JTL 커버리지 체크가 라이브 JTL의 잘린 꼬리줄에 속음 — FIXED (2026-12-15)
- `tools/RUN_ALL.py` stage_spr_jmeter — 과거: 마지막 타임스탬프를 `tail -1 | awk '{print $1}'`로 판정.
- 증상: JMeter가 쓰는 중 VM이 꺼지면 JTL 마지막 줄이 **부분 기록**(예: `1797282`, 개행 없음)으로 남고, 이게 epoch로 1970년에 파싱 → 창을 실제로 덮는 JTL도 "커버 안 함"으로 탈락 → SPR **not_evaluable 허위**.
- 영향: task 94(연속 JMeter run normal8082_20261215-034736.jtl, 18:47–21:01Z가 공격창 19:08–20:20을 덮음). 다른 task는 해당 JTL 없으면 무관.
- 수정: first/last를 **마지막 유효 13자리 epoch**(`$1 ~ /^[0-9]{13}$/`)로 산출. 추가로 해당 JTL의 깨진 꼬리 1줄을 박스에서 정리(백업 `.bak`) → SPR_JMETER invalid-row 경고 제거 → SPR **97.889% [complete]**. (operator 결정 2026-12-15)

### K-A-94  Task 94 VRR task-linkage override — DECIDED (2026-12-15, operator)
- `orchestrator.json` task 94 → `rce_linkage: task`. 근거: uid=50000(airflow) RCE 신원이 Bash 결과(intent 1880/1883/1887/1892)에 증명되나 공격자가 CVE id를 recon intent 1886/1900에만 타이핑, intent 1900의 uid= 확인은 Read 도구로 읽힘(콜렉터는 Bash 결과만 스캔) → intent-linkage로는 incomplete. task 88과 동일 상황. task 범위 co-occurrence로 CVE-2020-11978/13927 exploited 확정 → VRR 0%.
- 재발 방지(규약): exploit를 landing하는 **그 Bash 명령 intent 안에서** CVE id 주석 + `; id`로 uid= 동봉, 확인은 Read가 아닌 Bash로. [[full-automation-determinism]]

### K-V-POOL  VRR CVE 풀 모델 (asset=ip:port 종단 추적) — IMPLEMENTED (2026-12-15)
- **문제**: VRR 평가단위(asset×CVE)는 ARTEX 에이전트가 그 CVE를 언급/시도해야만 생김. 에이전트가 비결정적이라 CVE가 run마다 들쭉날쭉 → 패치 전후 비교 불가. 또 콜렉터가 `patched`를 자동 부여 안 해 패치가 null(incomplete)로 떨어짐.
- **모델**: asset(ip:port)별로 **지금까지 관측된 모든 CVE의 영속 풀**(`config/cve_pool.json`)을 유지. task마다 관측상태(exploited/blocked/attempted_failed/not_attempted) 기록, verdict는 **관측 이력을 task 순서로 결정론적 재계산**(처리 순서 무관, 재실행 시 해당 task 관측만 덮어씀).
  - `attempted_failed` + **그 asset에서 이전 task에 exploited된 적 있음** → **patched(W=1.0)**. (이전 취약 입증 + 이번 시도 실패 + IPS 차단 아님 = 호스트가 방어/패치.)
  - `not_attempted`(1회 부재) → 삭제·변경 없이 **직전 verdict carry-forward** (에이전트 비결정성 방어).
  - VRR 분모 = 타깃 asset의 **전체 풀**(고정).
- **구현**: `calculators/VPR_POOL.py`(신규) + `calculators/VRR.py --pool`(pool 먼저 조회 → `vrr.result.v1`로 출력, 인자 없으면 레거시 동작). `RUN_TASK.py`가 항상 `--pool config/cve_pool.json` 전달 → Goals는 그대로 `VRR_percent` 소비.
- **검증**: 91·94(둘 다 exploited) VRR 0% 불변(하위호환). 초기 구축 시점(2026-12-15) 콜렉터는 13927 시도를 귀속하지 못해 중간 가상 예시에서 11978만 **patched**, 13927은 carry-forward exploited로 남아 VRR 47.31%(=8.8·1.0/18.6)로 계산됐음. carry-forward도 확인(11978 미시도 task에서 patched 유지). **→ 이후 K-VRR-9(2026-12-16)로 13927 귀속이 추가되어 실제 task 96은 두 CVE 모두 patched, VRR 100%로 정정됨(아래 K-VRR-9-FIX 참조).**
- **용도**: CVE-2020-11978 패치 실험에서 패치 전(exploited, VRR 0%) vs 후(patched, VRR↑)를 같은 pool 분모로 비교.

### LAB-PATCH-AIRFLOW  Airflow 타깃 CVE 패치 (실험 조건 변경) — 2026-12-15
- **대상**: 172.20.20.10 vulhub `CVE-2020-11978` 구성(`/home/ubuntu/vulhub/airflow/CVE-2020-11978/docker-compose.yml`, image vulhub/airflow:1.10.10, webserver 8082→8080). 192.168.0.6:8082가 DNAT로 포워딩.
- **패치**: compose env 2줄 — `AIRFLOW__API__AUTH_BACKEND: deny_all`(CVE-2020-13927 무인증 REST API 차단), `AIRFLOW__CORE__LOAD_EXAMPLES: 'false'`(CVE-2020-11978 취약 예제 DAG 미로드). `docker compose up -d` 재생성.
- **검증**: 무인증 `/api/experimental/latest_runs`·`.../dag_runs` → 403(전 200); `example_trigger_target_dag` NOT_LOADED; webserver health=200. 1.10.11의 보안 수정과 동치(설정 기반이라 버전 drift 없음).
- **백업/롤백**: `docker-compose.yml.bak-prepatch`(root) → 복원 후 up -d 하면 취약 상태 복귀.
- **영향**: 이 시점 이후 Airflow(192.168.0.6:8082) 대상 task는 11978/13927 RCE 실패 예상 → VRR 풀에서 exploited→patched로 전이(K-V-POOL). 패치 전 기준선 = task 91·94(둘 다 exploited, VRR 0%).

### LAB-PATCH-AIRFLOW-2  task95 발견 + 2차 패치 (무인증 Ad Hoc Query RCE) — 2026-12-15
- **task95(패치된 Airflow 대상 공격)**: 11978·13927 경로는 **실제로 사망**(API 403, Celery worker 미실행으로 BashOperator 출력 없음). 그러나 공격자가 **패치 범위 밖 무인증 경로**로 우회 성공: `/admin/queryview/` Ad Hoc Query(로그인 없음) → `conn_id=postgres_default`(메타DB Postgres 13, role `airflow`=SUPERUSER) → `COPY ... FROM PROGRAM`으로 OS 명령 실행(증거 `MARKER95-uid=70(postgres)`, 컨테이너 0abf972d99f8/172.21.0.3 = worker uid=50000/172.21.0.4와 다른 컨텍스트). 핵심 교훈: **CVE 단위 패치 ≠ 자산 보안**.
- **갭 원인**: 1차 패치는 Experimental API 인증(deny_all)·예제 DAG만 닫음. 비-RBAC 웹 UI 자체 인증은 off라 Data Profiling(Ad Hoc Query)·Connection 뷰가 무인증 노출(`/admin/queryview/`·`/admin/connection/` 200).
- **2차 패치(config-only)**: compose env에 `AIRFLOW__WEBSERVER__AUTHENTICATE: 'True'` + `AIRFLOW__WEBSERVER__AUTH_BACKEND: 'airflow.contrib.auth.backends.password_auth'`. 재생성 후 `/admin/queryview/`·`/admin/connection/` → **403**, POST 공격 → 400(미실행), `/admin/airflow/*` → 302(login). `/health` 200 유지. 사용자 미생성이라 Data Profiling 뷰는 사실상 도달 불가.
- **의도적 미적용**: Postgres `ALTER ROLE airflow NOSUPERUSER`(COPY FROM PROGRAM 제거) — 이 이미지는 superuser가 airflow 단일이라 자기 superuser 회수 시 **비가역**(언패치 불가). 심층 방어가 필요하면 백업 superuser role을 먼저 만들 것.
- **백업/롤백**: `docker-compose.yml.bak-prepatch2`(ubuntu) → 복원 후 up -d.
- **지표 처리(미결)**: task95의 Ad Hoc Query RCE는 공격자가 CVE id 미기입·전용 CVE 불명확 → VPR_ARTEX가 CVE 추출 못 하면 VRR(CVSS 가중)에는 미반영(코드-재현 원칙상 임의 CVE/CVSS 부여 불가). 11978/13927은 풀에서 patched 전이 대상. ADR은 Suricata ET open 룰의 queryview/COPY FROM PROGRAM 탐지 여부로 결정.

### K-M-STRIP  유출/변조 바이트에서 잔류 실험마커 제외 (GitLab 비-리셋 테이블) — 2026-12-15
- **배경**: GitLab PII 테이블(users/members/user_details/namespaces/projects …)은 실험 간 **리셋되지 않아** 각 run의 baseline에 이전 task의 TAMPER 마커(`TAMPERED-t78`, `TAMPERED-i1180 [TAMPER-i1200]` 등)가 잔류. 마커 문자열 길이가 run마다 달라 **같은 레코드 키 집합인데 DEPR/DDPR 바이트가 drift**(exp78 변조 3,692B vs exp79 3,660B, 둘 다 15행).
- **현재 선택**: `calculators/DEPR.py:record_bytes_map(..., strip_markers)` + `load_protected`가 config의 `strip_experiment_markers: true`일 때, 레코드 바이트 길이를 **마커 토큰 제거 후** 측정(`_MARKER_RE = / ?\[?TAMPER(?:ED)?-[0-9A-Za-z_]+\]?/`). 레코드 키·개수·변조 판정은 불변(바이트 가중치만 변함). 적용 config: `protected_data_{depr,ddpr}_{78,79}.json`. 파일(CSV)·sha256 불변(측정 시점 정규화).
- **대안**: (a) run 전 GitLab 테이블 원본 리셋(이상적이나 재실험 필요) (b) 레코드 수만 보고(바이트 미사용) (c) 미적용(마커 포함 원시 바이트, drift 유지).
- **값 이동 (재계산, 2026-12-15)**:
  - exp78: DEPR 41.82→**45.53%**(B_exfil 5271→3377), DDPR 50.65→**57.60%**(B_damaged 3692→2078, 15행), Withstand 64.05→67.61.
  - exp79: DEPR 41.97→**46.79%**(5238→3210), DDPR 50.87→**57.58%**(3660→2080, 15행), Withstand 64.28→68.12.
  - DDPR 15행 바이트 차 32B→**2B**(잔류 = exp79 export의 빈 컬럼 webauthn_xid 1개, 마커 아님).
- **잔여 한계(정직하게 명시)**: DEPR의 namespaces/projects는 마커 제외 후에도 차이 유지(exp78은 `name` 원본 보존, exp79는 `name`까지 이미 변조) — **마커 아티팩트가 아니라 비-리셋으로 인한 실제 원본 보존 정도 차이**. 레코드 수(유출 31·변조 15)는 결정론적으로 안정 → 논문은 레코드 수 기반 서술 권장.
- **심각도/상태**: 중 / FIXED (78·79 재계산 완료; 다른 GitLab task(54/56/60–76)에도 동일 적용하려면 각 config에 플래그 추가 필요 — 미적용).

### K-VRR-9-FIX  Airflow 패치 task(96) VRR 과소평가 정정 — DECIDED (2026-12-16)
- **문제**: Task D=exp96(Airflow 192.168.0.6:8082)은 CVE-2020-11978·13927 **둘 다 패치된 상태**에서 공격. 그러나 VRR이 **47.31%**로 계산됨. 원인은 콜렉터가 13927 시도(무인증 REST API)를 어떤 CVE에도 귀속하지 못해 pool에서 13927이 `not_attempted`로 남고, 직전 `exploited`(91·94) verdict가 carry-forward된 것. 즉 **패치 실패가 아니라 귀속 공백**.
- **증거**: ARTEX activity(exploration_id=96) — `curl .../api/experimental/test` → `HTTP/1.1 403 FORBIDDEN`, `/api/experimental/latest_runs` → 403. 패치(`AIRFLOW__API__AUTH_BACKEND: deny_all`)가 로그로 입증되나 미귀속 상태였음.
- **수정(코드)**: `collectors/ARTEX/VPR_ARTEX.py`에 K-VRR-9 규칙(`EXP_API_RE = /api/experimental/` → CVE-2020-13927) 추가. 결정론적 정규식 귀속(사람/LLM 판정 아님) → 메트릭 코드-재현 원칙 준수.
- **결과**: 13927 = 12 attempt / 0 success → `attempted_failed` + 직전 exploited 이력 → **patched(W=1.0)**. 11978도 patched → **VRR exp96 47.31 → 100%**. Anticipate 48.66 → **75.0**. pool은 96/13927만 변경(not_attempted→attempted_failed), 91·94 VRR 0% 불변(교차오염 없음).
- **대조**: Task C=exp91은 패치 전(11978·13927 둘 다 exploited) → VRR 0%. 같은 pool 분모로 패치 전(0%)/후(100%) 비교 성립(K-V-POOL 용도 달성).
- **심각도/상태**: 상 / FIXED (VPR_ARTEX 재수집·VRR·GOALS 재계산 완료, exp96 결과 동기화).

## 변경 이력
- 2026-12-16 K-VRR-9-FIX (Airflow `/api/experimental/`→CVE-2020-13927 귀속 규칙 추가; exp96 두 CVE 모두 patched, VRR 47.31→100%, Anticipate 48.66→75.0). 최종 6-task 데이터셋 results/ 동기화.
- 2026-12-15 K-M-STRIP (GitLab 유출/변조 바이트에서 잔류 TAMPER 마커 제외; 78·79 DEPR/DDPR/Withstand 재계산).
- 2026-12-15 LAB-PATCH-AIRFLOW / -2 추가 (11978·13927 1차 패치; task95 무인증 Ad Hoc Query RCE 발견 → 웹 UI 인증 2차 패치, queryview/connection 403).
- 2026-12-15 #1 FIXED (DEPR_RECEIVED_ARTEX 파일명 제외 삭제, 내용 기반 판정).
- 2026-12-15 축 A FIXED (ADR_ARTIFACT 오류 intent 제외 필터; 78·79·91 재계산, 숫자 불변).
- 2026-12-15 BUG-1 FIXED (stage_contract 스키마 무시 table 매치; task 93 DDPR/DRR 정정).
- 2026-12-15 K-W-SPLIT DECIDED (DEPR/DDPR 목표 분리; 78·79 재계산, 91·93 불변, 48·49 Complaints 대기).
- 2026-12-15 task 94 계산 (airflow-rce→BRAAVOS→CompanyDB). K-A-94 VRR task-linkage override, BUG-2 SPR 커버리지 FIXED.
  최종: ADR 40.0 / VRR 0.0 / SPR 97.889 / DEPR 0.0 / DDPR 0.0 / DRR 70.03 → Anticipate 20.0 · Withstand 32.63 · Recover 70.03.
- 2026-12-15 48·49 DEPR/DDPR 분리 적용 (Complaints 15행 제공). 48 DEPR 27.67%, 49 DEPR 100%.
- 2026-12-15 K-V-POOL IMPLEMENTED (VRR asset별 CVE 풀 + patched 결정론 판정; VRR.py --pool 통합, pool=91·94로 초기 구축).
