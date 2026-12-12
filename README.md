# TriageIQ

**AI-driven alert triage and incident prioritization for network security teams.**

TriageIQ turns thousands of raw Suricata alerts into a short, ranked queue of incidents. It correlates alerts
into incidents, scores each one for risk with a machine-learning model, and uses a local LLM to explain the
top incidents in plain English with MITRE ATT&CK mapping. The ML model decides the ranking; the LLM only explains.

> Status: in development (10-day build, December 2026). Results below are filled in only from measured runs.

## The problem
SOC and network teams running Suricata receive thousands of alerts a day. Most are noise, so triage becomes
the bottleneck and real attacks get buried. Ranking by default rule severity is a weak signal.

## How it works
1. **Ingest**: parse Suricata `eve.json` alerts and flows
2. **Correlate**: group alerts into incidents (attacker, victim, time gap, kill-chain stage)
3. **Score**: XGBoost risk model, evaluated with leave-one-scenario-out
4. **Explain**: SHAP + local LLM (Ollama) summaries, validated ATT&CK IDs
5. **Present**: CLI table and dashboard of the top incidents

## Results
_To be filled from `results/metrics.json` after evaluation._

| Metric | Severity-only baseline | TriageIQ |
|---|---|---|
| Recall@10 | TBD | TBD |
| Precision@10 | TBD | TBD |
| Alert reduction (raw alerts to incidents) | - | TBD |

## Quick start (Kali Linux)
```bash
git clone https://github.com/pruthvi233/triageiq.git && cd triageiq
bash scripts/setup_kali.sh          # installs Suricata, rules, Python venv
source .venv/bin/activate
make replay                         # replay pcaps in data/raw/pcaps through Suricata
make scale                          # count raw alerts -> results/scale.json
```

## Project status
- [ ] Phase 1: setup, lab and data
- [ ] Phase 2: ingest, correlate, label
- [ ] Phase 3: features, model, evaluation
- [ ] Phase 4: SHAP, LLM triage, interface
- [ ] Phase 5: Docker, docs, release

## Limitations
_To be written honestly after evaluation._

## License
MIT
