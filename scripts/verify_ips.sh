#!/usr/bin/env bash
# Usage: bash scripts/verify_ips.sh SCENARIO IP [IP ...]
set -uo pipefail
name="$1"; shift
pcap=$(ls data/raw/pcaps/${name}.pcap* 2>/dev/null | head -n1)
eve="data/raw/suricata/${name}/eve.json"
[ -f "$pcap" ] || { echo "pcap not found for $name"; exit 1; }
for ip in "$@"; do
  pk=$(tshark -r "$pcap" -Y "ip.addr==$ip" 2>/dev/null | wc -l)
  al=0
  [ -f "$eve" ] && al=$(jq -c --arg ip "$ip" 'select(.event_type=="alert" and (.src_ip==$ip or .dest_ip==$ip))' "$eve" | wc -l)
  if [ "$pk" -eq 0 ]; then
    echo "!!! $ip   NOT FOUND IN PCAP - check for a typo"
  else
    echo "OK  $ip   packets: $pk   alerts: $al"
  fi
done
