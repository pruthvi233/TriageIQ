import json
from pathlib import Path

import requests

from triage.prompts import SYSTEM_PROMPT, build_user_prompt
from triage.validate import validate_technique

import os
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/chat")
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


def attach_technique(data):
    """Always sets attack_technique_id/name/status, so a report can never show
    a guessed technique without making clear whether it was validated."""
    tech_id, tech_name = validate_technique(data.get("likely_technique", ""))
    data["attack_technique_id"] = tech_id
    data["attack_technique_name"] = tech_name
    data["attack_technique_status"] = "validated" if tech_id else "NOT VALIDATED - outside local reference list"
    return data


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
            data = {
                "summary": f"Incident on host {inc.get('host','unknown')} with {inc['alert_count']} alert(s); model score {exp['score']}. LLM explanation unavailable ({error}).",
                "likely_technique": "",
                "next_steps": ["Review raw alerts manually", "Check external IPs against threat intel"],
            }

        data = attach_technique(data)
        results[incident_id] = {"score": exp["score"], "label": inc["label"], **data}

        tag = "TRUE " if inc["label"] == "TRUE" else "NOISE"
        tech_line = f"{data['attack_technique_id']} - {data['attack_technique_name']}" if data["attack_technique_id"] else "[NOT VALIDATED]"
        print(f"[{tag}] {incident_id}  score={exp['score']}  technique={tech_line}")
        print(f"        {data['summary']}")

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(results, indent=2))
    print(f"\n-> {out}")
    return results


if __name__ == "__main__":
    main()
