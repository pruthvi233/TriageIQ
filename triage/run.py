import json
import sys
from pathlib import Path

import requests

from triage.prompts import SYSTEM_PROMPT, build_user_prompt

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen2.5:3b"


def call_ollama(system_prompt, user_prompt):
    resp = requests.post(OLLAMA_URL, json={
        "model": MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "format": "json",
    }, timeout=60)
    resp.raise_for_status()
    return resp.json()["message"]["content"]


def validate(raw_text):
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return None, "invalid JSON from model"
    required = {"summary", "likely_technique", "next_steps"}
    if not required.issubset(data.keys()):
        return None, f"missing required keys, got {list(data.keys())}"
    if not isinstance(data["next_steps"], list):
        return None, "next_steps is not a list"
    return data, None


def main(incidents_path="data/incidents_labeled.json", explain_path="results/explanations.json", out="results/triage.json"):
    incidents = {i["incident_id"]: i for i in json.loads(Path(incidents_path).read_text())}
    explanations = json.loads(Path(explain_path).read_text())
    evaluation = json.loads(Path("results/evaluation.json").read_text())
    scores = evaluation["Model_logreg_LOOCV"]["scores"]

    results = {}
    for incident_id, inc in incidents.items():
        exp = dict(explanations[incident_id])
        exp["score"] = round(scores[incident_id], 3)
        user_prompt = build_user_prompt(inc, exp)

        raw = call_ollama(SYSTEM_PROMPT, user_prompt)
        data, error = validate(raw)

        if error:
            print(f"[FALLBACK] {incident_id}: {error}")
            data = {
                "summary": f"Incident on host {inc.get('host','unknown')} with {inc['alert_count']} alert(s); model score {exp['score']}. LLM explanation unavailable ({error}).",
                "likely_technique": "unknown - LLM output invalid",
                "next_steps": ["Review raw alerts manually", "Check external IPs against threat intel"],
            }

        results[incident_id] = {"score": exp["score"], "label": inc["label"], **data}
        tag = "TRUE " if inc["label"] == "TRUE" else "NOISE"
        print(f"[{tag}] {incident_id}  score={exp['score']}")
        print(f"        {data['summary']}")

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(results, indent=2))
    print(f"\n-> {out}")
    return results


if __name__ == "__main__":
    main()
