import json
from pathlib import Path

TECHNIQUES = json.loads(Path(__file__).parent.joinpath("attack_techniques.json").read_text())


def validate_technique(free_text):
    """Match free-text technique description against the local ATT&CK list.
    Returns (technique_id, technique_name) on a keyword match, or (None, None)
    if nothing matches - callers should drop the field rather than show an
    unvalidated guess as if it were a real ATT&CK mapping.
    """
    if not free_text:
        return None, None
    text = free_text.lower()
    best_id, best_name, best_hits = None, None, 0
    for tid, info in TECHNIQUES.items():
        hits = sum(1 for kw in info["keywords"] if kw in text)
        if hits > best_hits:
            best_id, best_name, best_hits = tid, info["name"], hits
    if best_hits == 0:
        return None, None
    return best_id, best_name
