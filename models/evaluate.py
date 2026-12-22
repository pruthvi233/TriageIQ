import json
from itertools import product
from pathlib import Path

from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import LeaveOneOut
from sklearn.preprocessing import StandardScaler

from models.baselines import BASELINES

FEATURE_COLS = ["alert_count", "unique_signature_count", "external_ip_count", "duration_seconds", "best_severity", "has_malware_keyword"]

def pairwise_accuracy(rows, scores):
    true_scores = [s for r, s in zip(rows, scores) if r["label"] == 1]
    noise_scores = [s for r, s in zip(rows, scores) if r["label"] == 0]
    if not true_scores or not noise_scores:
        return None, 0
    wins = sum(1 for t, n in product(true_scores, noise_scores) if t > n)
    ties = sum(1 for t, n in product(true_scores, noise_scores) if t == n)
    total = len(true_scores) * len(noise_scores)
    return (wins + 0.5 * ties) / total, total

def leave_one_out_scores(rows):
    X = [[r[c] for c in FEATURE_COLS] for r in rows]
    y = [r["label"] for r in rows]
    scores = [None] * len(rows)
    for train_idx, test_idx in LeaveOneOut().split(X):
        i = test_idx[0]
        X_train = [X[j] for j in train_idx]
        y_train = [y[j] for j in train_idx]
        if len(set(y_train)) < 2:
            scores[i] = 0.0
            continue
        scaler = StandardScaler().fit(X_train)
        clf = LogisticRegression(max_iter=1000, class_weight="balanced")
        clf.fit(scaler.transform(X_train), y_train)
        scores[i] = clf.predict_proba(scaler.transform([X[i]]))[0][1]
    return scores

def main(inp="data/features.json", out="results/evaluation.json"):
    rows = json.loads(Path(inp).read_text())
    results = {}

    for name, fn in BASELINES.items():
        scores = [fn(r) for r in rows]
        acc, n_pairs = pairwise_accuracy(rows, scores)
        results[name] = {"pairwise_accuracy": acc, "pairs": n_pairs, "scores": dict(zip((r["incident_id"] for r in rows), scores))}

    loo_scores = leave_one_out_scores(rows)
    acc, n_pairs = pairwise_accuracy(rows, loo_scores)
    results["Model_logreg_LOOCV"] = {"pairwise_accuracy": acc, "pairs": n_pairs, "scores": dict(zip((r["incident_id"] for r in rows), loo_scores))}

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(results, indent=2))

    print(f"Pairwise TRUE-vs-NOISE ranking accuracy ({n_pairs} comparisons: 7 TRUE x 4 NOISE)")
    print()
    for name, r in results.items():
        pct = f"{r['pairwise_accuracy']*100:.1f}%" if r["pairwise_accuracy"] is not None else "n/a"
        print(f"  {name:22} {pct:>8}")

    print()
    print("Per-incident ranking (sorted by Model score, highest first):")
    ranked = sorted(rows, key=lambda r: -loo_scores[rows.index(r)])
    for r in ranked:
        s = loo_scores[rows.index(r)]
        tag = "TRUE " if r["label"] else "NOISE"
        print(f"  [{tag}] {s:.3f}  {r['incident_id']}")

    return results

if __name__ == "__main__":
    main()
