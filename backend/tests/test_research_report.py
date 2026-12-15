import pytest

pytest.importorskip("sklearn")
from app import research_report as report


def test_pooled_metrics_and_sample_variation():
    reports = [{"statistical":{"tp":2,"fp":1,"fn":0,"tn":7,"precision":2/3,"recall":1.0,"f1":.8,"false_positive_rate":.125}},
               {"statistical":{"tp":1,"fp":0,"fn":1,"tn":8,"precision":1.0,"recall":.5,"f1":2/3,"false_positive_rate":0.0}}]
    result = report.aggregate(reports,"statistical")
    assert result["pooled"]["tp"] == 3
    assert result["pooled"]["recall"] == .75
    assert result["pooled"]["false_positive_rate"] == 1/16
    assert result["across_seeds"]["recall"]["min"] == .5
    assert result["across_seeds"]["recall"]["max"] == 1
    assert result["across_seeds"]["recall"]["sample_stddev"] > 0


@pytest.mark.parametrize("seeds",[[],[1,1],[-1],[2**32],[True],list(range(21))])
def test_invalid_seeds(seeds):
    with pytest.raises(ValueError):
        report.run(seeds)


def test_two_real_seed_runs():
    output = report.run([42,101])
    assert output["test_actor_windows"] == 960
    for method in report.METHODS:
        pooled = output["methods"][method]["pooled"]
        assert sum(pooled[k] for k in ("tp","fp","fn","tn")) == 960
        assert output["methods"][method]["across_seeds"]["recall"]["runs"] == 2
    assert output["runs"][0]["seed"] == 42 and output["runs"][1]["seed"] == 101
    assert output["limitations"].startswith("Descriptive")
