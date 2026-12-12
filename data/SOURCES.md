# Scenario sources and ground truth

| scenario_id | type (attack/benign/lab) | source URL | date | attacker IP | victim IP | time range (UTC) | expected true incidents | notes |
|---|---|---|---|---|---|---|---|---|
| 2026-10-01_natureforce | attack | https://www.malware-traffic-analysis.net/2026/10/01/index.html | 2026-10-01 | 107.175.82.242 (EXE download), 195.64.128.106 (RAT C2) | 10.10.1.128 (DESKTOP-4VGYQX7, user bdiaz) | starts about 19:27 UTC | 1-2 | CNCmachineRMS RAT; how many incidents depends on how we group in Phase 2 |
| benign_browsing_01 | benign | own capture on Kali (wlan0), normal browsing | 2026-12-12 | none | none | whole capture | 0 | every alert here is a false positive by definition |
| 2026-01-31_lumma | attack | https://malware-traffic-analysis.net/2026/01/31/index.html | 2026-01-27 | 153.92.1.49 (whitepepper.su, Lumma Stealer) | 10.1.21.58 (DESKTOP-ES9F3ML, user gwyatt) | starts about 23:05 UTC | 1 | Lumma Stealer; single C2 server, HTTP and TLS to the same IP |
| 2026-02-28_easyas123 | attack | https://www.malware-traffic-analysis.net/2026/02/28/index.html | 2026-02-28 | 45.131.214.85 (NetSupport Manager RAT C2, port 443) | 10.2.28.88 (DESKTOP-TEYQ2NR, user brolf) | starts about 19:55 UTC | 1 | repeated beaconing about once a minute; very high alert volume from few signatures |
