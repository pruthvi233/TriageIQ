# Scenario sources and ground truth

| scenario_id | type (attack/benign/lab) | source URL | date | attacker IP | victim IP | time range (UTC) | expected true incidents | notes |
|---|---|---|---|---|---|---|---|---|
| 2026-10-01_natureforce | attack | https://www.malware-traffic-analysis.net/2026/10/01/index.html | 2026-10-01 | 107.175.82.242 (EXE download), 195.64.128.106 (RAT C2) | 10.10.1.128 (DESKTOP-4VGYQX7, user bdiaz) | starts about 19:27 UTC | 1-2 | CNCmachineRMS RAT; how many incidents depends on how we group in Phase 2 |
