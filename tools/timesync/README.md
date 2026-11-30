# 실험망 시각 동기화 변경 기록 — 2026-11-20 (KST 01:16~01:20)

## 구성

| 역할 | 서버 | 방식 |
|---|---|---|
| 시간 서버 | Measure 192.168.0.13 | chrony `local stratum 8`, 허용 대역 192.168.0.0/24 · 192.168.56.0/24 · 172.20.20.0/24 (`/etc/chrony/conf.d/lab-master.conf`) |
| 시간 서버의 UTC 기준 | Measure | 외부 NTP(UDP 123)가 막혀 있음 → `lab-https-timesync.timer`(1시간마다)가 HTTPS Date 헤더의 초 경계를 측정(±0.1초)해, 서버 3곳 이상이 0.3초 이내로 일치하고 차이가 0.15초를 넘을 때만 보정. 로그는 `journalctl -u lab-https-timesync` |
| 클라이언트 | Suricata 192.168.0.6 · ARTEX 192.168.0.141 · JMeter 192.168.0.189 · Wazuh 192.168.56.128 | systemd-timesyncd, `/etc/systemd/timesyncd.conf.d/zz-resilience-lab.conf` (`NTP=` 비운 뒤 `NTP=192.168.0.13`) |

- Measure에 `htpdate`를 설치했으나 1초 단위로만 보정해 정확도가 부족 → 서비스 비활성화(패키지는 남김, 설정 백업 `/etc/default/htpdate.orig-20261120`).
- htpdate 시험 중 Measure 시계가 +1초씩 두 번 바뀌었고(01:16:18, 01:16:41 KST), 이후 `lab-https-timesync`가 +0.943초 보정(01:18:35 KST). 최종 HTTPS 기준 차이는 약 +0.1초.

## 서버별 시계 조정 (Measure 대비)

| 서버 | 동기화 전 (16:15:39Z 측정) | 조정 시점 (해당 장비 시계) | 조정량 | 동기화 후 (16:20:09Z 측정) |
|---|---|---|---|---|
| Suricata | +94.406초 | 2026-11-19T16:20:39Z → 16:19:06Z | **−93.1초 (뒤로 점프)** | +0.002초 |
| ARTEX | −0.156초 | 약 16:19:05Z | +1.46초 | +0.003초 |
| JMeter | +0.411초 | 약 16:19:45Z | +0.89초 | +0.004초 |
| Wazuh | +9.556초 | 2026-11-19T16:19:37Z → 16:19:29Z | −8.27초 | −0.017초 |

ARTEX·JMeter의 조정량이 측정 전 차이와 다른 것은, 그 사이 Measure 자체가 HTTPS 기준으로 약 +2초(htpdate) 후 보정되었기 때문.

## 로그 분석 시 주의

- **Suricata `eve.json`**: 2026-11-19T16:19:06Z~16:20:39Z 구간이 두 번 기록됨(조정 전 장비 시각과 조정 후 시각이 겹침). 이 시각 이전 이벤트는 ARTEX 기준 약 **−94.5초** 보정이 필요(Task 44 보고서와 동일). 이후 이벤트는 보정 불필요.
- **Wazuh `alerts.json`**: 16:19:29Z~16:19:37Z 구간 중복. 이전 이벤트는 약 −9.7초 보정.
- Task 37 시점의 시계 차이는 측정된 적 없음 → Task 37 Suricata/Wazuh 시각은 별도 추정 필요.
- 이후 실험부터는 시작 전에 `chronyc -n clients`와 각 서버의 `timedatectl timesync-status`로 동기화 상태를 확인하고 실험 기록에 남길 것.
