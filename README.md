# TriageIQ

**AI-driven alert triage and incident prioritization for network security teams.**

TriageIQ turns thousands of raw Suricata alerts into a short, ranked queue of incidents.
It correlates alerts into incidents, scores each one for risk with a machine-learning
model, and uses a local LLM to explain the top incidents in plain English with a
best-effort MITRE ATT&CK technique tag. **The ML model decides the ranking; the LLM
only explains it, and never changes a score.**

## The problem

SOC and network teams running Suricata receive thousands of alerts a day. Most are
noise, so triage becomes the bottleneck and real attacks get buried. Ranking by
default rule severity alone is a weak signal - this project measures exactly how weak,
and where it breaks.

## How it works

Suricata eve.json alerts
        |
   ingest + filter capture artifacts (count_alerts.py)
        |
   correlate into host-centric incidents (correlate.py)
        |
   label against documented ground truth (label.py)
        |
   extract features -> risk model, leave-one-out evaluated (features.py, evaluate.py)
        |
   explain the score with the model's own coefficients (explain.py)
        |
   local LLM (Ollama) writes a plain-English summary + validated ATT&CK tag (triage/run.py)
        |
   ranked incident list with explanations (results/triage.json)


Risk scoring is synchronous and sub-second - a dangerous incident can be acted on
immediately, without waiting for the LLM. The LLM explanation is a slower enrichment
step that runs afterward and never gates the ranking. See `docs/design-decisions.md`.

## Dataset

11 incidents, each fully labeled against a documented, verifiable ground truth:

- **6 real-world malware infections** (NetSupport RAT x2, Lumma Stealer, FormBook/XLoader,
  Kongtuke ClickFix, a NetSupport-style RAT via fake update), from published traffic-analysis
  exercises with known victim/attacker IPs.
- **3 attacks built in our own isolated lab** (VirtualBox, host-only network, Metasploitable2
  target): a full-port Nmap scan, an SSH brute force, and a real Metasploit exploit
  (vsftpd backdoor) that achieved a confirmed root shell.
- **2 benign recordings** of ordinary browsing traffic.

| | Count |
|---|---|
| Raw Suricata alerts | ~31,000 |
| Usable alerts (after filtering capture-artifact noise) | 860 |
| Incidents after correlation | 11 |
| True incidents (real attacks) | 7 |
| Noise incidents | 4 |

**A real finding, not an error:** 2 of our 3 self-generated lab attacks (the Nmap scan
and the SSH brute force) produced **zero usable Suricata alerts** with the free ET Open
ruleset. Suricata's free rules are tuned for known malware signatures, not generic
scanning or brute-force behavior - a genuine, citable limitation of signature-based IDS.

## Results

Pairwise TRUE-vs-NOISE ranking accuracy (28 comparisons: 7 TRUE x 4 NOISE):

| Method | Accuracy |
|---|---|
| B1: severity only (what a default dashboard shows) | 96.4% |
| B2: alert count | 89.3% |
| B3: hand-written heuristic | 100.0% |
| **Model (logistic regression, leave-one-out cross-validated)** | **100.0%** |

LLM triage: 11/11 incidents produced valid, schema-correct JSON with no fallbacks
needed. 7/11 technique guesses matched a known ATT&CK technique against a small local
reference list; the other 4 are shown explicitly as `[NOT VALIDATED]` rather than
displayed as if they were a confirmed mapping.

**The honest limitation:** our own confirmed root-compromise exploit
(`lab_vsftpd_exploit`, 1 precise alert: `GPL ATTACK_RESPONSE id check returned root`)
scores 0.372 - below several real-but-noisier incidents, and close to the noise
cluster. Every method we tried leans on alert *volume*; none of them correctly
weight a single, high-precision alert as highly as its real severity warrants. A
production version would need a feature that treats exact-match, high-fidelity
signature categories (like `ATTACK_RESPONSE`) as automatically high-priority
regardless of frequency.

## Project structure

pipeline/ ingest, correlate alerts into incidents, count artifacts
models/ feature extraction, baselines, leave-one-out model, explanations
triage/ LLM prompts, Ollama client, ATT&CK validation
data/ ground truth, labeled incidents, feature tables (generated)
results/ evaluation, explanations, final triage output (generated)
docs/ design decisions
tests/ unit tests for correlation, labeling, evaluation, validation


## Quick start

```bash
git clone https://github.com/pruthvi233/TriageIQ.git && cd TriageIQ
bash scripts/setup_kali.sh          # Suricata, rules, Python venv
source .venv/bin/activate
pip install -r requirements.txt
ollama serve &                      # in a separate terminal
ollama pull qwen2.5:3b

make replay                         # replay pcaps through Suricata (bring your own, see data/README.md)
python -m pipeline.correlate
python -m pipeline.label
python -m models.features
python -m models.evaluate
python -m models.explain
python -m triage.run
```

## Limitations

- 11 incidents is a small, fully-labeled dataset, not a production-scale benchmark.
  Every number here is real and traceable, but statistical confidence is limited -
  the project reports pairwise accuracy rather than a train/test split for this reason.
- ET Open free rules missed 2 of 3 self-generated attack techniques (scanning, brute
  force) entirely.
- All scoring methods under-weight single-alert, high-precision incidents relative to
  alert volume.
- The local LLM (qwen2.5:3b) produced reliable JSON but occasionally mischaracterized
  *why* a feature affected the score, even when the facts it stated were accurate.
- The ATT&CK validation list covers only the technique types present in this dataset
  (11 techniques), not the full framework.

## License

MIT
