import json
from pathlib import Path

from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from models.evaluate import FEATURE_COLS

def main(inp="data/features.json", out="results/explanations.json"):
    rows = json.loads(Path(inp).read_text())
    X = [[r[c] for c in FEATURE_COLS] for r in rows]
    y = [r["label"] for r in rows]

    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)
    clf = LogisticRegression(max_iter=1000, class_weight="balanced").fit(Xs, y)

    explanations = {}
    for row, xs in zip(rows, Xs):
        contributions = {col: round(float(coef * val), 3) for col, coef, val in zip(FEATURE_COLS, clf.coef_[0], xs)}
        top = sorted(contributions.items(), key=lambda kv: -abs(kv[1]))[:3]
        explanations[row["incident_id"]] = {
            "label": row["label"],
            "top_contributing_features": top,
            "all_contributions": contributions,
        }

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(explanations, indent=2))

    print(f"{'incident_id':55} top contributing features (feature: push toward TRUE(+) or NOISE(-))")
    for iid, e in explanations.items():
        tag = "TRUE " if e["label"] else "NOISE"
        parts = ", ".join(f"{name}={val:+.2f}" for name, val in e["top_contributing_features"])
        print(f"[{tag}] {iid:48} {parts}")

    print(f"\n-> {out}")
    return explanations

if __name__ == "__main__":
    main()
