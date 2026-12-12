#!/usr/bin/env bash
# One-time setup for TriageIQ on Kali Linux. Run from the repo root: bash scripts/setup_kali.sh
set -euo pipefail

echo "[*] Installing system packages"
sudo apt update
sudo apt install -y suricata jq tcpdump tshark git python3-venv python3-pip curl

echo "[*] Updating Suricata rules (ET Open)"
sudo suricata-update

echo "[*] Testing Suricata configuration"
sudo suricata -T -c /etc/suricata/suricata.yaml

echo "[*] Creating Python virtual environment (.venv)"
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo
echo "[+] Done. Next: source .venv/bin/activate"
echo "[+] Then run the sanity test from the README (Quick start, step 3)."
