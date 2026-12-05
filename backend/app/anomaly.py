"""Explainable statistical anomaly baseline for authorized login events."""
from collections import Counter
from math import comb
from typing import Iterable

MIN_BASELINE = 10
MIN_ACTOR_BASELINE = 10
MIN_OBSERVATIONS = 3
ALERT_ALPHA = 0.01


def _counts(rows: Iterable[dict]) -> tuple[Counter, Counter]:
    totals, failures = Counter(), Counter()
    for row in rows:
        if row["action"] == "login":
            actor = row["actor"]
            totals[actor] += 1
            failures[actor] += row["outcome"] == "failure"
    return totals, failures


def analyze(baseline: list[dict], recent: list[dict]) -> dict:
    """Fit a smoothed failure-rate baseline and test for unusual failure bursts.

    Cohorts are disjoint and supplied in ingestion order by the storage layer.
    The binomial tail is a ranking statistic, not an attack probability.
    """
    history, historical_failures = _counts(baseline)
    current, failures = _counts(recent)
    n_history = sum(history.values())
    n_current = sum(current.values())
    result = {
        "method": "laplace-smoothed-binomial-v1",
        "baseline_login_count": n_history,
        "evaluation_login_count": n_current,
        "status": "insufficient_baseline" if n_history < MIN_BASELINE else "ok",
        "findings": [],
    }
    if n_history < MIN_BASELINE:
        return result
    if not current:
        result["status"] = "no_recent_logins"
        return result
    # Bonferroni correction for the number of eligible actors.
    eligible = sum(n >= MIN_OBSERVATIONS for n in current.values())
    threshold = ALERT_ALPHA / max(eligible, 1)
    for actor, n in current.items():
        if n < MIN_OBSERVATIONS:
            continue
        personal = history[actor] >= MIN_ACTOR_BASELINE
        count = history[actor] if personal else n_history
        bad = historical_failures[actor] if personal else sum(historical_failures.values())
        p = (bad + 1) / (count + 2)
        k = failures[actor]
        tail = min(1.0, sum(comb(n, i) * p**i * (1 - p)**(n-i) for i in range(k, n+1)))
        if k < 3 or tail >= threshold or k <= n * p:
            continue
        result["findings"].append({
            "actor": actor,
            "observed_logins": n,
            "observed_failures": k,
            "baseline_source": "actor" if personal else "pooled",
            "baseline_logins": count,
            "baseline_failure_rate": round(p, 6),
            "expected_failures": round(n * p, 3),
            "tail_probability": tail,
            "alert_threshold": threshold,
            "explanation": "Login failures are unusually frequent relative to the selected historical baseline.",
        })
    result["findings"].sort(key=lambda item: (item["tail_probability"], item["actor"]))
    return result
