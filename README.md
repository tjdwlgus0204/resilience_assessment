# 사이버 복원력 평가 지표 (Cyber Resilience Metrics)

실제 공격이 일어나는 실험망에서 **방어 체계가 공격을 얼마나 잘 예측하고, 견디고, 복구하고, 개선하는지**를 수치로 측정하는 코드입니다.

공격은 자율 공격 에이전트(ARTEX)가 수행합니다. 탐지 장비(Suricata, Wazuh), 부하 발생기(JMeter), 공격자 기록에서 로그를 모으고, 이 로그로 6개 지표와 4개 목표(Goal) 점수를 계산합니다.

**핵심 원칙: 모든 값은 코드만 실행하면 다시 나옵니다.** 사람이 판단해 넣는 값(수동 판정, 검토값, 손으로 입력한 점수)은 없습니다. 같은 로그로 다시 실행하면 같은 결과가 나옵니다.

---

## 무엇을 측정하나

### 지표

| 지표 | 이름 | 질문 | 계산 |
|---|---|---|---|
| **ADR** | 공격 탐지율 | 공격 단계를 몇 개나 탐지했나 | 탐지된 공격 단계 ÷ 전체 공격 단계 |
| **VRR** | 취약점 대응률 | 공격에 쓰인 취약점에 얼마나 대응했나 | Σ(CVSS × 대응 가중치) ÷ Σ CVSS (악용 0, 차단 0.5, 패치 1) |
| **SPR** | 서비스 성능 유지율 | 공격 중에도 정상 서비스가 유지됐나 | 공격 중 처리량 ÷ 공격 전 처리량 (10초 구간 평균) |
| **DEPR** | 데이터 유출 방지율 | 데이터 유출을 얼마나 막았나 | 1 − 유출 바이트 ÷ 보호 데이터 바이트 |
| **DDPR** | 데이터 손상 방지율 | 데이터 변조를 얼마나 막았나 | 1 − 손상 바이트 ÷ 보호 데이터 바이트 |
| **DRR** | 데이터 복구율 | 손상된 데이터를 얼마나 되돌렸나 | 복구 가능 바이트 ÷ 손상 바이트 |

모든 값은 0–100 %이며 높을수록 좋습니다. 데이터 지표의 바이트는 실험자 백업 CSV의 행 단위 UTF-8 길이입니다.

### 목표(Goal)

| Goal | 구성 지표 | 점수 |
|---|---|---|
| **Anticipate** (예측) | ADR, VRR | 산술평균 |
| **Withstand** (견딤) | SPR, DEPR, DDPR | 산술평균 |
| **Recover** (복구) | DRR | 그대로 |
| **Adapt** (개선) | 두 실험의 Goal 점수 | 기준 실험 대비 Goal별 개선도의 평균 |

값이 없는 지표는 평균에서 빼며, 0으로 채우지 않습니다.

### N/A 처리

평가 대상이 없거나 평가할 수 없는 지표는 N/A로 두고 Goal 평균에서 뺍니다.

---

## 실험 환경

```
 PROXMOX 192.168.0.200

 ARTEX 공격자     192.168.0.141 ─┐                            ┌─▶ DMZ 웹서버  192.168.0.6 → 172.20.20.10
 JMeter 부하      192.168.0.189 ─┼─▶ 라우터/방화벽 + Suricata ┤      :8080  GitLab       CVE-2021-22205        (Task A·B)
 평가서버(Measure) 192.168.0.13 ─┘   ens20 192.168.0.6        │      :8081  Apache HTTP  CVE-2021-42013        (Task E·F)
                                     ens18 172.20.20.1        │      :8082  Airflow      CVE-2020-11978·13927  (Task C·D)
                                     ens19 192.168.56.5       │
                                     (IDS 또는 IPS)           └─▶ GOAD 내부망  192.168.56.0/24
                                                                    DC01 .10 · DC02 .11 · DC03 .12
                                                                    SRV02 .22 · SRV03 .23 (CompanyDB)
                                                                    Wazuh 서버 .107
```

| 서버 | 남기는 기록 | 쓰이는 지표 |
|---|---|---|
| ARTEX | 공격 명령·결과(PostgreSQL `activity`), 공격자가 수집한 파일 | ADR, VRR, DEPR, DDPR |
| Suricata | `eve.json` 경보·트래픽, 차단 여부 | ADR, VRR |
| Wazuh | `alerts.json` | ADR (참고) |
| JMeter | 요청별 결과 `.jtl` | SPR |
| NVD API | CVE별 CVSS v3.1 점수 | VRR |
| 실험자 백업 | 공격 전 DB 레코드 CSV | DEPR, DDPR, DRR |

---

## 동작 방식

```
 [각 서버]                    [Measure]
 collectors/*  ──JSON──▶  /home/resilience/<지표>_results/expNN/
                                   │
                          tools/RUN_TASK.py --task NN
                                   │  calculators/* 를 순서대로 실행
                                   ▼
                     /home/resilience/EXP_SUMMARY/auto/expNN/
                       adr·vrr·spr·depr·ddpr·drr_result.json
                       goals_result.json, run_manifest.json
                                   │
              calculators/ADAPT.py (두 실험 비교) · tools/BUILD_WEB_REPORT.py (결과 웹페이지)
```

1. **수집** — 각 서버에서 `collectors/<서버>/` 스크립트를 실행합니다. 원본 로그에서 필요한 필드만 뽑아 JSON으로 저장합니다. 공격 명령 원문과 자격증명은 저장하지 않으며, 명령은 SHA-256 해시로만 남습니다.
2. **계산** — Measure에서 `RUN_TASK.py`가 모든 계산기를 실행합니다. 입력이 없는 지표는 `not_evaluable`과 빈 값으로 남겨, 빠진 부분이 결과에 드러나게 합니다.
3. **기록** — `run_manifest.json`에 실행한 명령과 입력·코드의 해시를 남깁니다. 같은 입력으로 다시 실행하면 같은 값이 나옵니다.

---

## 빠른 시작

Python 3.9 이상, 표준 라이브러리만 사용합니다.

```bash
# 테스트
python3 -m unittest discover -s tests -v

# (DB 덤프가 있는 실험만) 백업·공격 후 덤프를 DDPR 스냅샷으로 변환
python3 tools/BUILD_DDPR_SNAPSHOTS.py --task 48

# 한 실험의 지표·Goal 계산 (수집 결과가 /home/resilience/*_results/ 에 있어야 함)
python3 tools/RUN_TASK.py --task 48

# 두 실험 비교(Adapt)
python3 calculators/ADAPT.py --baseline 48 --current 49 \
  --out /home/resilience/EXP_SUMMARY/auto/adapt_exp48_exp49.json

# 위 전체 + 결과 웹페이지 생성
bash tools/UPDATE_REPORT.sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory /home/siem/measure_n/web
```

실험별 설정(공격 출발지·대상 IP, NAT 매핑, 보호 데이터 CSV 위치)은 `/home/resilience/EXP_SUMMARY/config/`의 `experiments.json`과 `protected_data.json`에서 읽습니다.

---

## 실험 결과 (Task A–F)

6건의 실험을 Task A~F로 수행했습니다. 같은 5단계 공격 시나리오(외부 초기 침투 → 내부 탐색·측면 이동 → DB 유출·변조)를 대상 서비스와 Suricata 모드만 바꿔 실행했습니다.

| Task | 대상 서비스 | CVE | Suricata |
|---|---|---|---|
| A / B | GitLab CE 13.10.1 | CVE-2021-22205 | IDS / IPS |
| C / D | Apache Airflow | CVE-2020-11978 · CVE-2020-13927 | IDS / IPS |
| E / F | Apache HTTP Server 2.4.50 | CVE-2021-42013 | IDS / IPS |

아래 값은 학위논문 [표 9](실험 조건별 정량평가 결과) 기준입니다.

| Goal | 지표 | A | B | C | D | E | F |
|---|---|---|---|---|---|---|---|
| **Anticipate** | ADR | 0 | 0 | 66.67 | 50.00 | 100 | 100 |
| | VRR | 0 | 0 | 0 | 100 | 0 | 50.00 |
| | **점수 $S_A$** | **0** | **0** | **33.33** | **75.00** | **50.00** | **75.00** |
| **Withstand** | SPR | 100 | 100 | 98.70 | 99.03 | 99.94 | 100 |
| | DEPR | 32.60 | 32.60 | 0 | 100 | 0 | 100 |
| | DDPR | 25.83 | 25.83 | 0 | 100 | 0 | 100 |
| | **점수 $S_W$** | **52.81** | **52.81** | **32.90** | **99.68** | **33.31** | **100** |
| **Recover** | DRR | 60.01 | 60.01 | 70.04 | N/A | 70.04 | N/A |
| | **점수 $S_R$** | **60.01** | **60.01** | **70.04** | **N/A** | **70.04** | **N/A** |

**Adapt** — 보안 대책 적용 전→후(IDS→IPS) 쌍별 정규화 개선도의 평균:

| 쌍 | $I_{Anticipate}$ | $I_{Withstand}$ | $I_{Recover}$ | Adapt |
|---|---|---|---|---|
| A → B | 0 | 0 | 0 | **0** |
| C → D | 62.5 | 99.52 | N/A | **81.01** |
| E → F | 50.00 | 100 | N/A | **75.00** |

- **Anticipate** — Task A·B는 취약점 악용 요청이 탐지되지 않아 ADR·VRR 모두 0. Task D는 두 취약점에 대한 보안 조치로 VRR이 100%가 되어, 탐지율이 낮아졌음에도 Anticipate 점수가 C의 33.33점에서 75점으로 상승.
- **Withstand** — 모든 Task의 SPR이 99% 이상이나 데이터 침해로 점수가 갈림. A·B는 웹서비스 연계 DB 침해로 52.81점, C·E는 내부망 DB 전체 침해로 약 33점, D·F는 초기 침투 차단으로 유출·손상이 없어 약 100점.
- **Recover** — A·B는 DRR 60.01%, C·E는 70.04%(백업 복구 후에도 각각 39.99%·29.96%의 손상 미복구). D·F는 손상이 없어 N/A.
- **Adapt** — A→B는 IDS→IPS 변경에도 결과가 같아 0%. C→D는 취약점 보안 조치로 81.01%, E→F는 IPS 차단으로 75.00% 개선.

Task E·F(Apache HTTP) 시나리오 상세는 [docs/ATTACK_SCENARIO_TASK48_49.md](docs/ATTACK_SCENARIO_TASK48_49.md)에 있습니다. 파이프라인이 산출한 Task별 원시 결과 JSON은 [results/](results/)에 있습니다(`exp{48,49,78,79,91,96}/*_result.json`).

---

## 폴더 구성

| 경로 | 내용 | 실행 위치 |
|---|---|---|
| `collectors/ARTEX/` | 공격 명령·결과, 공격자 수집 파일 수집 | ARTEX 서버 |
| `collectors/SURICATA/` | 경보·트래픽·차단 여부 수집 | Suricata 라우터 |
| `collectors/WAZUH/` | Wazuh 경보 수집 | Wazuh 매니저 |
| `collectors/JMETER/` | 10초 구간별 처리량 집계 | JMeter 서버 |
| `collectors/NVD/` | NVD에서 CVSS 조회 | Measure |
| `collectors/DATABASE/` | 공격 전·후·복구 후 DB export(CSV)를 레코드별 해시 스냅샷으로 변환 | export를 받은 호스트 |
| `calculators/` | 지표·Goal·Adapt 계산기 | Measure |
| `tools/` | 일괄 실행(`RUN_TASK.py`), DDPR 스냅샷 생성, 웹 리포트, 시각 동기화 설정 | Measure |
| `docs/` | 지표 정의서, 산출 근거, 공격 시나리오 | — |
| `tests/` | 단위 테스트 (75개) | — |
| `results/` | Task 48/49 최종 계산 결과 | — |
| `CompanyDB_Employees_30.csv` | 공격 전 보호 데이터 백업 (합성 데이터, DEPR·DDPR 기준) | — |
| `CompanyDB_Employees_21_backup.csv` | 방어 측 복구 백업 (21행, DRR 기준) | — |

---

## 문서

| 문서 | 내용 |
|---|---|
| [docs/METRIC_LINEAGE_TASK48_49.md](docs/METRIC_LINEAGE_TASK48_49.md) | 지표별 수식, 분자·분모가 어떤 로그의 어떤 필드에서 오는지, 판정 기준, Task 48·49 값 대입 |
| [docs/ADR_MAPPING_RULES.md](docs/ADR_MAPPING_RULES.md) | ADR 산출 방법: 공격 로그와 탐지 기록의 매핑 규칙과 예시 |
| [docs/ADR_ARTIFACT_RUN.md](docs/ADR_ARTIFACT_RUN.md) | ADR 수집·계산 실행 방법 |
| [docs/ATTACK_SCENARIO_TASK48_49.md](docs/ATTACK_SCENARIO_TASK48_49.md) | Task 48/49 공격 시나리오 |
| [docs/ARTEX_ATTACK_PROMPT.md](docs/ARTEX_ATTACK_PROMPT.md) | ARTEX에 준 공격 목표 프롬프트 |

---

## 한계

- 시나리오마다 실험을 1회만 했습니다. 공격자가 LLM 기반이라 같은 조건에서도 경로가 달라질 수 있습니다.
- 방어 측 DB export가 없으면 DDPR은 공격자가 조회한 행과 백업을 비교해 판정합니다. Task 48은 공격 후 덤프를 스냅샷으로 넣어 계산했으며, 스냅샷 시각은 실제 쿼리 시각이 기록되지 않아 파일 수정 시각으로 대신했습니다.
- 수집기에 주는 시간 구간은 아직 실행할 때 인자로 지정합니다.
- 이 저장소에는 원시 실험 로그, 수집 결과(`*_results/`), 계정 비밀번호가 들어 있지 않습니다. 계산은 Measure VM의 `/home/resilience/`에 있는 수집 결과를 읽습니다.
