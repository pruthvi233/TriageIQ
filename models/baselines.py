def severity_score(row):
    sev = row["best_severity"] if row["best_severity"] else 3
    return -sev

def alert_count_score(row):
    return row["alert_count"]

def heuristic_score(row):
    sev = row["best_severity"] if row["best_severity"] else 3
    return row["has_malware_keyword"] * 100 - sev + min(row["external_ip_count"], 5)

BASELINES = {
    "B1_severity_only": severity_score,
    "B2_alert_count": alert_count_score,
    "B3_heuristic": heuristic_score,
}
