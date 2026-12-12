#!/usr/bin/env bash
# Usage: bash scripts/import_pcap.sh ZIP_FILE PASSWORD SCENARIO_NAME
set -euo pipefail
zip="$1"; pw="$2"; name="$3"
tmp="$(mktemp -d)"
unzip -q -P "$pw" "$zip" -d "$tmp"
pcap="$(find "$tmp" -type f \( -iname '*.pcap' -o -iname '*.pcapng' \) | head -n 1)"
[ -n "$pcap" ] || { echo "No pcap found in zip"; rm -rf "$tmp"; exit 1; }
dest="data/raw/pcaps/${name}.${pcap##*.}"
mv "$pcap" "$dest" && rm -rf "$tmp"
ls -lh "$dest"
