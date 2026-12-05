import pytest

pytest.importorskip("sklearn")
import numpy as np

from app.evaluation import (
    ACTORS, CALIBRATION_WINDOWS, FEATURES, TEST_WINDOWS, TRAIN_WINDOWS,
    evaluate, feature_matrix, metrics, synthetic_cohorts,
)


def test_confusion_matrix_and_undefined_rates():
    result = metrics([True, True, False, False, False], [True, False, True, False, False])
    assert result == dict(tp=1, fp=1, fn=1, tn=2, precision=0.5,
                          recall=0.5, f1=0.5, false_positive_rate=1/3)
    assert metrics([], [])["precision"] is None
    assert metrics([False], [False])["recall"] is None
    with pytest.raises(ValueError):
        metrics([True], [])


def test_cohorts_disjoint_and_labels_external():
    history, train, calibration, test = synthetic_cohorts(42)
    assert len(train) == TRAIN_WINDOWS
    assert len(calibration) == CALIBRATION_WINDOWS
    assert len(test) == TEST_WINDOWS
    cohorts = [history, *train, *calibration, *(window for window, _ in test)]
    events = [event for cohort in cohorts for event in cohort]
    assert len({id(event) for event in events}) == len(events)
    assert all(set(event) == {"actor", "action", "outcome"} for event in events)
    assert all(len(labels) == ACTORS for _, labels in test)
    assert {label for _, labels in test for label in labels.values()} == {
        "routine", "failure_burst", "benign_high_volume"
    }


def test_feature_extraction_and_pooled_fallback():
    def event(actor, outcome):
        return {"actor": actor, "action": "login", "outcome": outcome}
    history = [event("a", "success") for _ in range(10)]
    recent = [event("new", "failure") for _ in range(3)] + [event("a", "success")]
    actors, matrix = feature_matrix(history, recent)
    assert actors == ["new"]
    assert matrix.shape == (1, len(FEATURES))
    assert matrix[0, 1] == 1.0
    assert matrix[0, 2] > 0
    assert np.isfinite(matrix).all()


def test_end_to_end_reproducible_and_complete():
    report = evaluate(42)
    assert report == evaluate(42)
    assert report["training_actor_windows"] == ACTORS * TRAIN_WINDOWS
    assert report["calibration_actor_windows"] == ACTORS * CALIBRATION_WINDOWS
    assert report["test_actor_windows"] == ACTORS * TEST_WINDOWS
    assert report["calibration_fpr"] <= report["target_calibration_fpr"]
    scenarios = report["scenarios"]
    positives = scenarios["failure_burst"]["samples"]
    assert sum(s["samples"] for s in scenarios.values()) == report["test_actor_windows"]
    for model in ("statistical", "isolation_forest"):
        result = report[model]
        assert result["tp"] + result["fn"] == positives
        assert result["tp"] + result["fp"] + result["tn"] + result["fn"] == report["test_actor_windows"]
        assert result["tp"] + result["fp"] == sum(s[model + "_alerts"] for s in scenarios.values())
        assert 0 <= result["false_positive_rate"] <= 1
        assert result["tp"] > 0  # planted bursts are detectable on this fixture


def test_changing_test_labels_cannot_change_model_or_alerts(monkeypatch):
    from app import evaluation

    original = evaluation.synthetic_cohorts(42)
    history, train, calibration, test = original
    first = evaluate(42)
    relabeled = [(window, {actor: "routine" for actor in labels}) for window, labels in test]
    monkeypatch.setattr(evaluation, "synthetic_cohorts", lambda seed: (history, train, calibration, relabeled))
    second = evaluate(42)
    assert first["isolation_forest_threshold"] == second["isolation_forest_threshold"]
    assert first["calibration_fpr"] == second["calibration_fpr"]
    for method in ("statistical", "isolation_forest"):
        assert first[method]["tp"] + first[method]["fp"] == second[method]["fp"]
        assert second[method]["recall"] is None
