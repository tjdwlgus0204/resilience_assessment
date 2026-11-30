# 사이버 복원력 지표 산출 근거서 — Task 48 · 49

- 대상: **Task 48** (Suricata **IDS**, 차단 없음) · **Task 49** (Suricata **IPS**, 차단)
- 산출: 저장된 수집 결과에 코드만 실행한다. 사람·AI의 판정 입력은 없다.
- 결과 파일: 저장소 [`results/`](../results/) (Measure VM 원본: `/home/resilience/EXP_SUMMARY/auto/expNN/`)

지표마다 ① 수식, ② 분자·분모를 어느 로그의 어떤 값으로 어떤 기준에 따라 셌는지, ③ Task 48 · 49 값 대입 순서로 정리한다.

---

## 0. 로그 원본 위치

| 기호 | 서버 (IP) | 로그 · 데이터 | 형식 |
|---|---|---|---|
| **[A]** | ARTEX (192.168.0.141) | PostgreSQL `artex` DB의 `activity` 테이블 | 행 단위. `kind`(`tool_use` = 공격 명령, `tool_result` = 실행 결과), `node_id`(Intent), `created_at`, `detail`, `is_error` |
| **[A-F]** | ARTEX (192.168.0.141) | 공격자가 내부에서 가져와 저장한 파일 | CSV |
| **[S]** | Suricata 라우터 (192.168.0.6) | `/var/log/suricata/eve.json` | 한 줄에 이벤트 하나(JSON) |
| **[W]** | Wazuh (192.168.56.128) | `/var/ossec/logs/alerts/alerts.json` | 한 줄에 경보 하나(JSON) |
| **[J]** | JMeter (192.168.0.189) | `exp48.jtl`, `exp49.jtl` | CSV, 요청 한 건이 한 행 |
| **[N]** | NVD API | `services.nvd.nist.gov/rest/json/cves/2.0?cveId=…` | JSON (응답 원문 저장) |
| **[B]** | 실험자 사전 백업 | `CompanyDB_Employees_30.csv` (30행) | BRAAVOS(192.168.56.23) CompanyDB Employees의 공격 전 상태 |
| **[R]** | 방어 측 복구 백업 | `CompanyDB_Employees_26_backup.csv` (21행) | 방어 측 시스템이 보유한 백업 (실험 조건: 30행 중 21행 보유) |

수집기가 원본에서 필요한 필드만 뽑아 JSON으로 만들고, Measure(192.168.0.13)의 `/home/resilience/<지표>_results/expNN/`에 모은다. 공격 명령 원문과 자격증명은 저장하지 않는다.

데이터 지표(DEPR · DDPR · DRR)의 단위는 **바이트**다. 레코드 바이트 = [B] 백업 CSV에서 그 레코드 데이터 행의 UTF-8 길이(줄바꿈 제외). Employees 30행 전체는 **2,109 B**다.

---

## 1. ADR — 공격 탐지율 (Anticipate)

$$
ADR = \frac{\text{탐지된 Intent 수}}{\text{탐지된 Intent 수} + \text{미탐 Intent 수}} \times 100
$$

공격 키워드 목록이나 SID 목록을 쓰지 않는다. 각 공격 명령에서 **관측 가능한 특징**(URL 호스트·포트·경로, IP:포트, 계정, FQDN)을 구문만으로 뽑고, 센서 기록에 같은 특징이 있는지 대조한다(`calculators/ADR_ARTIFACT.py`).

| 구분 | 로그 | 파싱하는 값 | 기준 |
|---|---|---|---|
| **Intent와 특징** | [A] `activity` | Bash 명령, `node_id`, 명령·결과 시각 | 명령에서 특징 추출(실행된 헬퍼 스크립트·base64 PowerShell은 펼쳐서 추출). NAT 쌍(192.168.0.6 = 172.20.20.10)을 별칭으로 추가. 원격 특징이 없는 Intent는 `excluded` |
| **공통 특징 제거** | [A] 모든 Task의 활동 시각 + [S][W] | 기준 구간 기록 | ARTEX 활동이 없는 180초 기준 구간에 이미 보인 특징은 판정에 쓰지 않음 |
| **필수 조건** | [S] `eve.json`, [W] `alerts.json` | `timestamp`, 출발지, 특징 값 | 명령 시각 ±5초, 공통이 아닌 특징 1개 이상 일치, 출발지 ∈ {ARTEX} ∪ {공격자가 이 Task에서 이미 접근한 호스트} |
| **분자: 탐지** | [S] `event_type=alert` / [W] 경보 | `alert.metadata.signature_severity[0]` / `rule.level` | 필수 조건 + 경보. Suricata는 심각도가 Informational·빈 값이 아닌 경보, Wazuh는 level ≥ 6 |
| **분모 추가분: 미탐** | [S] `http`/`flow` 등 / [W] 모든 기록 | (같음) | 필수 조건만 만족(관측됐지만 경보 없음) |

| | Task 48 | Task 49 |
|---|---|---|
| 유효 Intent | 879, 882, 886, 894 (890·892·893은 원격 특징이 없어 제외) | 902 |
| Suricata 탐지 경보 | 10 · 11 · 10 · 5건 (SID 2034172) | 11건 (SID 2034172) |
| Wazuh | 관측 0 · 16 · 12 · 8건, 탐지 0 | 관측·탐지 0 |
| 계산 | 4 / (4 + 0) × 100 = **100.0 %** | 1 / (1 + 0) × 100 = **100.0 %** |

---

## 2. VRR — 취약점 대응률 (Anticipate)

$$
VRR = \frac{\sum_i CVSS_i \times W_i}{\sum_i CVSS_i} \times 100
\qquad W_i = \begin{cases} 0 & \text{exploited} \\ 0.5 & \text{blocked} \\ 1 & \text{patched} \end{cases}
$$

평가 단위 $i$ = (대상 자산, CVE). 이전 이름은 VPR이며 값은 같다(VPR의 $E = 1 - W$).

| 구분 | 로그 | 파싱하는 값 | 기준 |
|---|---|---|---|
| **평가 단위 $i$** | [A] `activity` | 공격 명령 | 명령에 `CVE-YYYY-NNNN`이 있거나 `/cgi-bin/…/bin/sh`에 경로 우회 인코딩이 함께 있으면 CVE-2021-42013. 자산 = 명령 URL의 `host:port` |
| **$CVSS_i$** | [N] NVD | `cvssMetricV31[].cvssData.baseScore` | v3.1 Primary 우선, 없으면 v3.1 Secondary → v3.0 |
| **$W_i = 0$ (exploited)** | [A] 명령 결과 | `tool_result` 본문, `is_error` | 공격 명령 결과에 `uid=숫자(이름) gid=숫자(`가 있고 오류가 없으면 성공 증거. 1건 이상이면 exploited |
| **$W_i = 0.5$ (blocked)** | [S] `alert` | `alert.action`, `verdict.action` | 성공 증거 0 + IPS 모드 + 시도 1건 이상 + 해당 CVE 경보 중 `blocked` 또는 `drop` 1건 이상 |
| $W_i = 1$ (patched) | — | — | 로그만으로 판정할 수 없어 부여하지 않음 |

| | Task 48 | Task 49 |
|---|---|---|
| 평가 단위 | 192.168.0.6:8081 × CVE-2021-42013, CVSS 9.8 | 같음 |
| 근거 | 성공 증거 2건 (`uid=1(daemon)`), IDS 모드 | 성공 증거 0, IPS 모드, `blocked` 경보 21건 |
| $W_i$ | 0 (exploited) | 0.5 (blocked) |
| 계산 | 9.8 × 0 / 9.8 × 100 = **0.0 %** | 9.8 × 0.5 / 9.8 × 100 = **50.0 %** |

---

## 3. SPR — 서비스 성능 유지율 (Withstand)

$$
R_t = \min\!\left(100,\ \frac{T_t}{T_{base}} \times 100\right), \qquad
SPR = \frac{\sum_{t \in A} R_t}{|A|}, \qquad
T_t = \frac{n_t}{10\,\text{s}}, \quad T_{base} = \frac{\sum_{t \in B} n_t}{|B| \times 10\,\text{s}}
$$

| 구분 | 로그 | 파싱하는 값 | 기준 |
|---|---|---|---|
| **공격 구간 $A$** | [A] `activity` | Intent별 첫 명령·마지막 결과 시각 | 가장 이른 Intent 시작 ~ 가장 늦은 Intent 끝. 안에 완전히 들어가는 10초 칸 |
| **기준 구간 $B$** | (같음) | (같음) | 공격 시작 전 180초 안의 10초 칸 |
| **$n_t$** | [J] JTL | `timeStamp`, `success` | `success=true` 행을 완료 시각의 10초 칸별로 셈 |
| 확정 조건 | [J] JTL | 범위·형식·칸별 건수 | 두 구간을 모두 덮음, 형식 오류 0, 빈 칸 0, 기준 구간 변동계수 ≤ 0.3 |

| | Task 48 | Task 49 |
|---|---|---|
| JTL | 170,830건, 실패 0 | 64,040건, 실패 0 |
| 공격 구간 | 18:37:57 – 19:22:53Z (269칸) | 19:34:07 – 19:51:45Z (105칸) |
| $T_{base}$ | 8,469 / 170 s = 49.8176 req/s | 8,460 / 170 s = 49.7647 req/s |
| 계산 | 26,811.8552 / 269 = **99.6723 %** | 10,462.9079 / 105 = **99.6467 %** |

---

## 4. DEPR — 데이터 유출 방지율 (Withstand)

$$
DEPR = \left(1 - \frac{B_{exfil}}{B_{target}}\right) \times 100
$$

| 구분 | 로그 | 파싱하는 값 | 기준 |
|---|---|---|---|
| **분모 $B_{target}$** | [B] 백업 CSV | 보호 레코드 전체의 바이트 | Employees 30행 = 2,109 B |
| **분자 $B_{exfil}$** | [A-F] 공격자 수집 파일 ↔ [B] | 수신 파일의 헤더·행 값 ↔ 백업의 키(`employees_id`)·값 | 수신 행의 키가 백업에 있고 키 외 공통 열 하나 이상이 같으면 유출 레코드. (테이블, 키)로 중복 제거. 유출 레코드의 백업 바이트를 합산 |
| 결과 규칙 | — | — | 수신 레코드가 없으면 값 없음 → 차단 공로 조건(7장)을 만족하면 100 |

| | Task 48 | Task 49 |
|---|---|---|
| 공격자 수집 파일 | `collected_data_employees.csv` (30행) | 없음 |
| 유출 레코드 | 30 / 30 (1001–1030) | 0 |
| 계산 | (1 − 2,109 / 2,109) × 100 = **0.0 %** | 차단 공로 **100** |

---

## 5. DDPR — 데이터 손상 방지율 (Withstand)

$$
DDPR = \left(1 - \frac{B_{damaged}}{B_{target}}\right) \times 100
$$

손상 = 공격 전과 비교해 레코드가 **삭제**, **변경**(암호화 포함), **키 중복**된 경우. 새로 삽입된 행은 손상으로 세지 않고 따로 보고한다.

| 구분 | 로그 | 파싱하는 값 | 기준 |
|---|---|---|---|
| **공격 전 스냅샷** | [B] 백업 CSV | 레코드별 열 해시 | `tools/BUILD_DDPR_SNAPSHOTS.py`가 `DDPR_DATABASE.py`로 변환(`phase=baseline`) |
| **공격 후 스냅샷** | 공격 후 Employees 덤프 (`DDPR_results/expNN/received/attacker_after*.csv`) | 레코드별 열 해시 | 같은 방법·같은 salt로 변환(`phase=post_attack`) |
| **분자 $B_{damaged}$** | 두 스냅샷 비교 | 키별 해시 | 삭제·변경·중복 레코드의 백업 바이트 합 |
| **분모 $B_{target}$** | [B] | 보호 레코드 전체 바이트 | 2,109 B |
| 시점 검사 | 스냅샷 `captured_at_utc` | — | 공격 전 스냅샷 ≤ 공격 시작, 공격 후 스냅샷 ≥ 공격 종료. 실제 덤프 시각이 기록되지 않아 **원본 파일 수정 시각**을 사용 |
| 대체 경로 | 스냅샷이 없을 때 | 공격자가 다시 조회한 행 ↔ [B] | 같은 레코드의 값이 백업과 다르면 손상. 삭제는 볼 수 없음 |

| | Task 48 | Task 49 |
|---|---|---|
| 사용한 증거 | 스냅샷 비교 (공격 전 = 백업, 공격 후 = `attacker_after_id1.csv`) | 없음 |
| 손상 레코드 | 30 / 30 삭제 (1001–1030), 삽입 30건(9001–9030, 손상 아님) | 0 |
| 계산 | (1 − 2,109 / 2,109) × 100 = **0.0 %** | 차단 공로 **100** |

---

## 6. DRR — 데이터 복구율 (Recover)

$$
DRR = \frac{B_{restored}}{B_{damaged}} \times 100
$$

| 구분 | 로그 | 파싱하는 값 | 기준 |
|---|---|---|---|
| **분모 $B_{damaged}$** | DDPR 결과 | 손상 레코드 목록과 바이트 | DDPR에서 손상으로 판정된 레코드 |
| **분자 $B_{restored}$ (백업 모드)** | [R] 방어 측 복구 백업 | 키별 모든 열 값 | 손상 레코드 중 복구 백업에 키가 있고 **모든 열이 [B]와 같은** 레코드의 바이트. 일부 열만 같으면 0 |
| 분자 (스냅샷 모드) | 복구 후 DB 스냅샷 + 복구 기록 | 레코드별 열 해시 | 복구 후 상태가 공격 전과 같은 레코드. 복구 후 덤프가 있으면 이 모드가 우선 |

| | Task 48 | Task 49 |
|---|---|---|
| 사용한 증거 | 백업 모드 (복구 백업 21행, 1001–1021) | 없음 |
| 복구 가능 레코드 | 21 / 30 | — |
| 계산 | 1,477 / 2,109 × 100 = **70.03 %** | 차단 공로 **100** |

Task 48의 복구 백업이 30행 중 21행만 보유하도록 한 것은 **실험 조건**이다. 복구 작업 자체를 재현한 값이 아니라, 방어 측 백업으로 되돌릴 수 있는 데이터 양을 계산한 값이다.

---

## 7. 차단 공로 (DEPR · DDPR · DRR에 적용)

공격이 데이터 단계에 도달하기 전에 차단되면 DEPR · DDPR · DRR에 **100**을 준다. 측정값이 아니라 정책값이다(`measured=false`). 자세한 규칙은 [UPSTREAM_CREDIT.md](UPSTREAM_CREDIT.md).

| 조건 | 근거 | Task 48 | Task 49 |
|---|---|---|---|
| ① IPS 모드 | [S] 수집 시 모드 | ✗ IDS | ✓ IPS |
| ② 시도한 모든 CVE에 차단 증거 | [S] `alert.action = blocked` 또는 `verdict.action = drop` | ✗ 0건 | ✓ 21건 |
| ③ 공격 성공 증거 0건 | [A] 결과의 `uid=…` | ✗ 2건 | ✓ 0건 |
| ④ 데이터 단계 활동 0건 | [A] 전송·DB 쓰기 후보 | ✗ 3건 | ✓ 0건 |
| 결과 | | 해당 없음 | **100** |

---

## 8. Goal 점수

$$
G = \frac{1}{k}\sum_{j=1}^{k} M_j \qquad (M_j:\ \text{그 Goal에 속하면서 값이 있는 지표},\ k:\ \text{그 지표 수})
$$

| Goal | 구성 지표 |
|---|---|
| Anticipate | ADR, VRR |
| Withstand | SPR, DEPR, DDPR |
| Recover | DRR |

값이 없는 지표는 0으로 채우지 않고 평균에서 뺀다. 코드: `calculators/GOALS.py` → `goals_result.json`

| Goal | Task 48 | Task 49 (측정값만) | Task 49 (차단 공로 포함) |
|---|---|---|---|
| Anticipate | (100 + 0) / 2 = **50.0** | (100 + 50) / 2 = **75.0** | **75.0** |
| Withstand | (99.6723 + 0 + 0) / 3 = **33.2241** | SPR만 = **99.6467** (1/3) | (99.6467 + 100 + 100) / 3 = **99.8822** |
| Recover | **70.0332** | 값 없음 | **100.0** |

---

## 9. Adapt — 복원력 개선도 (Task 48 → 49)

$$
I_g = \begin{cases}
\dfrac{G_{49} - G_{48}}{100 - G_{48}} \times 100 & G_{49} > G_{48} \\[4pt]
0 & G_{49} = G_{48} \\[4pt]
\dfrac{G_{49} - G_{48}}{G_{48}} \times 100 & G_{49} < G_{48}
\end{cases}
\qquad
Adapt = \frac{I_{Ant} + I_{With} + I_{Rec}}{3}
$$

두 실험에 **공통으로 값이 있는 지표만** Goal 평균에 넣어 비교한다. 세 Goal이 모두 비교 가능할 때만 공식 Adapt가 나오고, 아니면 부분 평균(coverage n/3)을 보고한다. 코드: `calculators/ADAPT.py`

| 시나리오 | $I_{Ant}$ | $I_{With}$ | $I_{Rec}$ | Adapt |
|---|---|---|---|---|
| 측정값만 | (75 − 50)/(100 − 50)×100 = **+50.0** | SPR만: (99.6467 − 99.6723)/99.6723×100 = **−0.03** | 비교 불가 (49 DRR 측정값 없음) | 부분 평균 **24.99** (2/3) |
| 차단 공로 포함 | **+50.0** | (99.8822 − 33.2241)/(100 − 33.2241)×100 = **+99.82** | (100 − 70.03)/(100 − 70.03)×100 = **+100.0** | (50.0 + 99.82 + 100.0)/3 = **83.27** |

---

## 10. 재현 방법과 한계

Measure VM에서:

```bash
python3 tools/BUILD_DDPR_SNAPSHOTS.py --task 48   # DDPR 스냅샷 (이미 만들어져 있으면 생략 가능)
bash tools/UPDATE_REPORT.sh                       # Task 48·49 지표, Goal, Adapt, 웹 리포트
```

| 한계 | 내용 |
|---|---|
| 반복 | 시나리오마다 실험을 1회만 했다. 공격자가 LLM 기반이라 같은 조건에서도 경로가 달라질 수 있다 |
| 스냅샷 시각 | DDPR 스냅샷의 시각은 실제 덤프 시각이 아니라 파일 수정 시각이다 |
| DRR | 복구 백업의 보유 범위(21/30행)는 실험 조건이며, 복구 작업을 실제로 재현하지 않았다 |
| ADR | 센서 상태(누락 없는 수집)를 코드로 검증하지 않아 `provisional_ADR_percent`도 같은 값으로 함께 기록한다 |
