#!/usr/bin/env bash
# Runs TriageIQ via Docker Compose, adapting automatically:
# - If Ollama is already running on the host, use it directly (fast path, no container needed).
# - Otherwise, spin up an Ollama container and let it pull the model itself (slower, first run only).
set -euo pipefail
cd "$(dirname "$0")/.."

if curl -s -m 2 http://localhost:11434/api/tags >/dev/null 2>&1; then
  echo "[*] Found a running host Ollama - using it directly, no extra container needed."
  export TRIAGEIQ_OLLAMA_URL="http://host.docker.internal:11434/api/chat"
  docker compose up --build triageiq
else
  echo "[*] No running host Ollama found - starting one in a container (it will pull the model itself)."
  export TRIAGEIQ_OLLAMA_URL="http://ollama:11434/api/chat"
  docker compose --profile container-ollama up --build
fi
