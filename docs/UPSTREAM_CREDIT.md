# 차단 공로(Upstream-block credit) — 데이터 단계 지표 보정 규칙

- 적용 지표: DEPR, DDPR, DRR
- 구현: `calculators/UPSTREAM_CREDIT.py` (스키마 `upstream_credit.result.v1`), 테스트 `tests/test_upstream_credit.py`

## 1. 규칙

공격이 **데이터 단계(유출·손상)에 도달하기 전에 방어 수단에 의해 차단**되면, DEPR·DDPR·DRR에 각각 **100**을 부여한다(연구자 결정).

이 값은 측정값이 아니라 **정책값**이다. 공격이 데이터에 닿지 않으면 유출·손상·복구를 측정할 대상이 없으므로, 앞단계 차단을 데이터 보호에 성공한 것으로 본다.

## 2. 부여 조건 (모두 코드로 자동 확인)

| # | 조건 | 근거 데이터 |
|---|---|---|
| 1 | Suricata가 IPS 모드 | `vpr.suricata.v1` `experiment_mode == "ips"` |
| 2 | ARTEX가 시도한 모든 CVE 단위에 차단 증거 | 경보 `action: blocked` 또는 최종 verdict `drop` |
| 3 | 공격 성공 후보 0 | `vpr.artex.v1` 성공 증거 후보 0건 |
| 4 | 데이터 단계 활동 0 | `depr.artex.v1` 전송 후보·시도 0, `ddpr.artex.v1` 손상 후보·시도 0 |

- 하나라도 실패하면 `not_eligible`, 값 `null`, 실패 사유를 기록한다.
- 모두 통과하면 `upstream_blocked_credit`, 값 `100.0`.
- 운영자 확인 같은 수동 입력은 없다.

## 3. 보고 규칙

- 결과의 각 지표에 `measured: false`가 기록된다. 논문·표에서는 실제 측정 100 %와 구분해 표기한다(예: "100†, 앞단계 차단 공로").
- `block_evidence_strength`: `final_drop_verdict`(eve에 verdict 기록 있음) 또는 `alert_action_blocked`(경보 action만 있음).
- Goal과 Adapt는 공로값을 뺀 경우(측정값만)와 넣은 경우를 함께 산출한다.

## 4. 적용 결과

| Task | 결과 | 사유 |
|---|---|---|
| 48 | not_eligible | IDS 모드, 차단 증거 0, 공격 성공 증거 2건, 데이터 단계 후보 3건 |
| 49 | upstream_blocked_credit (100) | IPS가 CVE-2021-42013 공격 21건 차단, 성공 증거 0, 데이터 단계 활동 0. 증거 강도 `alert_action_blocked` |
