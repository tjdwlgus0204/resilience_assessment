# ADR 실행 방법 (관측 특징 매칭)

공격 키워드 목록·SID 목록 없이, ARTEX 명령에서 뽑은 **관측 가능 특징**을 Suricata·Wazuh 기록과
대조해 Intent 단위 ADR을 산출한다. 패턴은 공격마다 그 공격의 명령에서 새로 만들어진다.
매핑 규칙과 예시는 [ADR_MAPPING_RULES.md](ADR_MAPPING_RULES.md), Task 48·49 값은 [METRIC_LINEAGE_TASK48_49.md](METRIC_LINEAGE_TASK48_49.md) 1장.

| 파일 | 실행 위치 | 역할 |
|---|---|---|
| `tools/COLLECT_ADR.py` | Measure | 공격 후 수집: ARTEX 조회 → 시간 구간 계산 → 센서 추출 → 회수 |
| `collectors/SURICATA/ADR_SURICATA_EVE.py` | Suricata 라우터 | `eve.json`에서 필요한 필드만 추출 (드라이버가 올려서 실행) |
| `collectors/WAZUH/ADR_WAZUH_ALERTS.py` | Wazuh 매니저 호스트 | `alerts.json`에서 필요한 필드만 추출 (드라이버가 올려서 실행) |
| `calculators/ADR_ARTIFACT.py` | Measure | 기록 대조 → Intent 판정 → ADR (`RUN_TASK.py`가 호출) |

`collectors/ARTEX/ADR_ARTEX.py`는 ADR 계산에는 쓰지 않지만, SPR·DDPR이 공격 구간 입력(`expN-artex.json`)으로 쓴다.

## 실행

```bash
# 1) 공격이 끝난 뒤 수집 (Task마다 ADR_results/expN/artifact/ 에 저장)
export ARTEX_PW=... SURICATA_PW=... WAZUH_PW=...   # 인자·파일로 넘기지 않는다
python3 -I tools/COLLECT_ADR.py --task 48 \
    --artex target@192.168.0.141 --artex-db-container artex-global-postgres-1 \
    --suricata goad@192.168.0.6 \
    --wazuh siem@192.168.56.128 --wazuh-jump goad@192.168.0.6 \
    --wazuh-manager-container single-node-wazuh.manager-1

# 2) 지표 계산 (ADR 포함 전 지표)
python3 tools/RUN_TASK.py --task 48
```

수집 절차 (`COLLECT_ADR.py`, Task마다):

1. ARTEX DB에서 그 Task의 Bash 명령과 실행된 도우미 파일을 읽고, **메모리에서** 관측 특징을 뽑는다.
   명령 원문은 실험 계정 비밀번호가 들어 있어 디스크에 쓰지 않는다. 비밀값처럼 보이는 문자열이 든
   특징은 버린다.
2. ARTEX 시각으로 구간을 계산한다: 첫 활동 − (기준 구간 180초 + 여유 600초) ~ 마지막 명령 종료 + 여유.
3. 센서에 추출기를 올려 **시간 구간만** 넘겨 실행한다. 공격 IP로 센서에서 거르지 않는다. Wazuh 기록에는
   출발지가 없고, 측면 이동은 장악된 호스트에서 출발하며, 흔한 특징을 거르려면 평상시 트래픽도 필요하다.
4. 결과를 받아오고 센서의 임시 파일을 지운다.

`ADR_results/expN/artifact/`에 남는 것: `features.jsonl`, `activity_times.jsonl`, `eve.json.gz`,
`wazuh.json.gz`, `collection.json`(구간·호스트·건수·SHA-256). 결과는 `EXP_SUMMARY/auto/expN/adr_result.json`
(schema `adr.result.v2`).

## 값의 출처

고정된 실험값은 없다. 코드에 상수로 남은 것은 표준값과 지표 정의 파라미터뿐이다.

| 값 | 출처 |
|---|---|
| 공격 IP (`verified_source_ip`), NAT 쌍 | `EXP_SUMMARY/config/experiments.json`. 실험자가 직접 기록. Task별 재정의 가능 |
| Task 활동 구간, 명령, 도우미 파일 | ARTEX `activity` 테이블 |
| 기준 구간 | ARTEX 활동 시각으로 계산. Task 첫 활동에서 시작해, 직전 180초 안에 다른 Task 활동이 있으면 그 시각으로 끝점을 앞당기길 반복해 **활동이 없는 180초**를 찾는다. 결과의 `window.walked_back_to`에 과정이 남는다 |
| 센서 로그 구간 | 기준 구간 시작 ~ 마지막 명령 종료 (+`--margin-seconds`). 세션이 명령 종료 후에도 열려 있을 수 있어 끝점은 명령 기준 |
| 서버 주소·컨테이너명 | CLI 인자 |
| 비밀번호 | 환경변수 `ARTEX_PW`, `SURICATA_PW`, `WAZUH_PW` |
| HTTP·HTTPS 기본 포트 80·443 | IANA 표준 |
| Wazuh 탐지 기준 level 6 | Wazuh 규칙셋 등급 정의 (level 3 = 성공한/인가된 이벤트, level 6 = 공격을 뜻하는 최하위 등급). `--wazuh-min-level` |
| 허용 오차 5초, 기준 구간 180초 | **지표 정의 파라미터** (`--tolerance-seconds`, `--baseline-seconds`) |

## 결과 파일 (`adr.result.v2`)

| 키 | 내용 |
|---|---|
| `ADR_percent`, `numerator`, `denominator` | 공식 값 (Suricata + Wazuh level ≥ 6) |
| `provisional_ADR_percent` 등 | 같은 값. GOALS·ADAPT·웹 데이터가 읽는 기존 키라 그대로 둔다 |
| `by_sensor` | `all_sensors`, `suricata_only` 각각의 ADR |
| `intents` | Intent별 상태와 Suricata 경보·관측, Wazuh 탐지·관측 건수 |
| `patterns` | 매칭에 쓴 특징과 흔한 특징으로 제외한 특징 |
| `window`, `parameters`, `inputs` | 기준 구간 계산 과정, 파라미터, 입력 파일 SHA-256 |

## Task 48·49 결과

| Task | 기준 구간 | ADR | Intent (Suricata 경보/관측, Wazuh 관측/탐지) |
|---|---|---|---|
| 48 | 18:28:12~18:31:12 (2회 앞당김 — Task 47 공격 때문) | 100 % (4/4) | 879 10/46 0/0 · 882 11/41 16/0 · 886 10/30 12/0 · 894 5/16 8/0 · 890·892·893 제외 |
| 49 | 19:29:53~19:32:53 (앞당김 없음) | 100 % (1/1) | 902 11/14 0/0 |

단위 테스트: `tests/test_adr_artifact.py`.
