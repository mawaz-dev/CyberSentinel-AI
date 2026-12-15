"""Reproducible multi-seed synthetic benchmark; no operational performance claims."""
import argparse
import json
import statistics

from app.evaluation import evaluate

DEFAULT_SEEDS = (42, 101, 202, 303, 404)
METHODS = ("statistical", "isolation_forest")
RATES = ("precision", "recall", "f1", "false_positive_rate")


def ratio(n,d):
    return n/d if d else None


def aggregate(reports, method):
    counts = {key:sum(r[method][key] for r in reports) for key in ("tp","fp","fn","tn")}
    tp,fp,fn,tn = (counts[k] for k in ("tp","fp","fn","tn"))
    pooled = {**counts,"precision":ratio(tp,tp+fp),"recall":ratio(tp,tp+fn),
              "f1":ratio(2*tp,2*tp+fp+fn),"false_positive_rate":ratio(fp,fp+tn)}
    variation = {}
    for metric in RATES:
        values = [r[method][metric] for r in reports if r[method][metric] is not None]
        variation[metric] = ({"runs":len(values),"mean":statistics.mean(values),
                              "min":min(values),"max":max(values),
                              "sample_stddev":statistics.stdev(values) if len(values)>1 else None}
                             if values else {"runs":0,"mean":None,"min":None,"max":None,"sample_stddev":None})
    return {"pooled":pooled,"across_seeds":variation}


def run(seeds=DEFAULT_SEEDS):
    seeds = tuple(seeds)
    if not 1 <= len(seeds) <= 20 or any(type(s) is not int or not 0 <= s < 2**32 for s in seeds) or len(set(seeds)) != len(seeds):
        raise ValueError("Use 1–20 distinct integer seeds in [0, 2**32 - 1]")
    reports = [evaluate(seed) for seed in seeds]
    return {"dataset":"synthetic-login-cohorts-v1","seeds":list(seeds),
            "test_actor_windows":sum(r["test_actor_windows"] for r in reports),
            "versions":reports[0]["versions"],"methods":{m:aggregate(reports,m) for m in METHODS},
            "runs":reports,"limitations":"Descriptive variability on separately generated synthetic cohorts; not confidence intervals, independent real-world validation or deployed model performance."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds",type=int,nargs="+",default=list(DEFAULT_SEEDS))
    args = parser.parse_args()
    try:
        report = run(args.seeds)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False))


if __name__ == "__main__":
    main()
