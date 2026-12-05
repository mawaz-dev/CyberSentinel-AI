"""Offline synthetic benchmark; no live data, credentials or model deployment."""
import argparse
import json
from collections import Counter
from math import log1p, sqrt

import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from app.anomaly import analyze

ACTORS = 24
HISTORY_WINDOWS = 10
TRAIN_WINDOWS = 20
CALIBRATION_WINDOWS = 10
TEST_WINDOWS = 20
TARGET_FPR = 0.05
FEATURES = ("log_login_count", "failure_rate", "standardized_excess_failures")


def _window(rng, rates, *, labeled=False):
    """Generate one complete actor cohort, with labels external to event rows."""
    events, labels = [], {}
    for index, rate in enumerate(rates):
        actor = f"synthetic-{index:02d}"
        n = int(rng.integers(8, 25))
        scenario = "routine"
        if labeled:
            draw = rng.random()
            if draw < 0.12:
                scenario = "failure_burst"
                rate = 0.75
            elif draw < 0.24:
                scenario = "benign_high_volume"
                n = int(rng.integers(40, 65))
        failures = rng.random(n) < rate
        events.extend(
            {"actor": actor, "action": "login", "outcome": "failure" if bad else "success"}
            for bad in failures
        )
        labels[actor] = scenario
    return events, labels


def synthetic_cohorts(seed):
    """Generate disjoint, ordered cohorts; only final windows have injected bursts."""
    rng = np.random.default_rng(seed)
    rates = rng.uniform(0.02, 0.20, ACTORS)
    history = [event for _ in range(HISTORY_WINDOWS) for event in _window(rng, rates)[0]]
    train = [_window(rng, rates)[0] for _ in range(TRAIN_WINDOWS)]
    calibration = [_window(rng, rates)[0] for _ in range(CALIBRATION_WINDOWS)]
    test = [_window(rng, rates, labeled=True) for _ in range(TEST_WINDOWS)]
    return history, train, calibration, test


def _login_counts(events):
    totals, failures = Counter(), Counter()
    for event in events:
        if event["action"] == "login":
            actor = event["actor"]
            totals[actor] += 1
            failures[actor] += event["outcome"] == "failure"
    return totals, failures


def feature_matrix(history, window):
    """Use history only for expected rates; actor identifiers are not features."""
    ht, hf = _login_counts(history)
    totals, failures = _login_counts(window)
    actors = sorted(a for a, n in totals.items() if n >= 3)
    pooled = (sum(hf.values()) + 1) / (sum(ht.values()) + 2)
    rows = []
    for actor in actors:
        n, k = totals[actor], failures[actor]
        p = (hf[actor] + 1) / (ht[actor] + 2) if ht[actor] >= 10 else pooled
        rows.append([log1p(n), k / n, (k - n * p) / sqrt(n * p * (1 - p))])
    return actors, np.asarray(rows, dtype=float).reshape(-1, len(FEATURES))


def metrics(truth, predicted):
    """Compute binary confusion counts and rates; undefined rates are JSON null."""
    if len(truth) != len(predicted):
        raise ValueError("truth and predictions must have equal length")
    tp = sum(t and p for t, p in zip(truth, predicted))
    fp = sum(not t and p for t, p in zip(truth, predicted))
    fn = sum(t and not p for t, p in zip(truth, predicted))
    tn = sum(not t and not p for t, p in zip(truth, predicted))

    def ratio(n, d):
        return n / d if d else None

    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
    }


def evaluate(seed=42):
    history, train, calibration, test = synthetic_cohorts(seed)
    train_x = np.vstack([feature_matrix(history, window)[1] for window in train])
    calibration_x = np.vstack([feature_matrix(history, window)[1] for window in calibration])
    model = IsolationForest(n_estimators=128, random_state=seed, n_jobs=1)
    model.fit(train_x)
    # Smaller scores are more anomalous. Select the cutoff only on normal calibration
    # samples; strict inequality keeps tied scores from inflating calibration alerts.
    cal_scores = model.score_samples(calibration_x)
    threshold = float(np.quantile(cal_scores, TARGET_FPR, method="lower"))
    truth, statistical, isolation = [], [], []
    scenarios = {}
    for window, labels in test:
        actors, x = feature_matrix(history, window)
        findings = {f["actor"] for f in analyze(history, window)["findings"]}
        ml_alerts = model.score_samples(x) < threshold
        for actor, ml_alert in zip(actors, ml_alerts):
            scenario = labels[actor]
            stat_alert = actor in findings
            truth.append(scenario == "failure_burst")
            statistical.append(stat_alert)
            isolation.append(bool(ml_alert))
            counts = scenarios.setdefault(scenario, {"samples": 0, "statistical_alerts": 0, "isolation_forest_alerts": 0})
            counts["samples"] += 1
            counts["statistical_alerts"] += int(stat_alert)
            counts["isolation_forest_alerts"] += int(ml_alert)
    return {
        "dataset": "synthetic-login-cohorts-v1",
        "seed": seed,
        "versions": {"numpy": np.__version__, "scikit-learn": sklearn.__version__},
        "features": FEATURES,
        "history_login_events": len(history),
        "training_actor_windows": len(train_x),
        "calibration_actor_windows": len(calibration_x),
        "test_actor_windows": len(truth),
        "target_calibration_fpr": TARGET_FPR,
        "calibration_fpr": float(np.mean(cal_scores < threshold)),
        "isolation_forest_threshold": threshold,
        "statistical": metrics(truth, statistical),
        "isolation_forest": metrics(truth, isolation),
        "scenarios": scenarios,
        "limitations": "Synthetic failure-burst labels only; no real-world performance or production model claim.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if not 0 <= args.seed <= 2**32 - 1:
        parser.error("seed must be in [0, 2**32 - 1]")
    print(json.dumps(evaluate(args.seed), indent=2, allow_nan=False, sort_keys=True))


if __name__ == "__main__":
    main()
