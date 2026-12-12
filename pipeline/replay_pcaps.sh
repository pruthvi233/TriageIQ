#!/usr/bin/env bash
# Replay every pcap through Suricata and keep one eve.json per scenario.
# Usage: bash pipeline/replay_pcaps.sh [pcap_dir] [out_dir]
set -uo pipefail

PCAP_DIR="${1:-data/raw/pcaps}"
OUT_DIR="${2:-data/raw/suricata}"
CONFIG="${SURICATA_CONFIG:-/etc/suricata/suricata.yaml}"

command -v suricata >/dev/null || { echo "[!] suricata not found. Run scripts/setup_kali.sh"; exit 1; }
mkdir -p "$OUT_DIR"
shopt -s nullglob

count=0
for pcap in "$PCAP_DIR"/*.pcap "$PCAP_DIR"/*.pcapng; do
  name="$(basename "${pcap%.*}")"
  if [ -n "${ONLY:-}" ] && [[ "$name" != *"$ONLY"* ]]; then continue; fi
  out="$OUT_DIR/$name"
  rm -rf "$out"; mkdir -p "$out"
  echo "[*] Replaying: $name"
  # -k none: ignore bad checksums (common in captured pcaps)
  if ! suricata -c "$CONFIG" -r "$pcap" -l "$out" -k none >"$out/suricata.stdout.log" 2>&1; then
    echo "[!] Failed: $name (see $out/suricata.stdout.log)"
    continue
  fi
  if [ -f "$out/eve.json" ]; then
    alerts=$(grep -c '"event_type":"alert"' "$out/eve.json" || true)
    echo "    alerts: ${alerts:-0}"
  else
    echo "[!] No eve.json produced for $name"
  fi
  count=$((count + 1))
done

echo "[+] Replayed $count pcap(s) into $OUT_DIR"
