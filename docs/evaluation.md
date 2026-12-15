# Patch 06: offline synthetic anomaly evaluation

## Question
How does a transparent failed-login statistic compare with an unsupervised
Isolation Forest under controlled, reproducible login patterns?

## Protocol

- Seeded NumPy generator, 24 synthetic actors, fixed actor-specific routine
  failure probabilities sampled uniformly from 0.02 to 0.20.
- Disjoint ordered cohorts: ten historical windows (estimate failure rates),
  20 routine training windows (fit model), ten routine calibration windows
  (choose threshold), and 20 held-out test windows (compute metrics).
- Each routine actor window contains 8–24 login events. In test only, each actor
  window has a 12% chance of an injected 75%-failure-rate burst (positive label),
  and a separate 12% chance of benign high volume (40–64 logins with routine
  failure probability, negative label). Labels are scenario assignments, not
  known attacks or a function of observed failures.
- The features are log(1 + login count), observed failure fraction and
  standardized excess failures relative to the historical smoothed failure
  rate. An actor ID is used for grouping, not as an input feature.
- Fit 128 Isolation Forest trees on routine training features only. Choose
  the lower 5th-percentile score on routine calibration features, with a strict
  score-below-cutoff alert to handle ties. The empirical calibration false-positive
  rate is reported; it is not a guarantee on held-out data.
- Run the unchanged Patch 05 baseline on each held-out actor cohort using the
  same fixed history. Both methods report actor-window-level confusion counts,
  precision, recall, F1 and false-positive rate. Undefined denominators give null.
  The methods have different threshold-selection rules, so this is not an
  equal-FPR comparison.

## Reproduction

From the backend directory, use Python 3.11 or 3.12:

```sh
pip install -r requirements-evaluation.txt
python -m app.evaluation --seed 42
python -m app.evaluation --seed 123
python -m pytest -q
```

## Example run

Actual local seed-42 run with NumPy 2.3.5 and scikit-learn 1.8.0:
3,808 historical logins, 480 training actor windows, 240 calibration windows,
480 held-out actor windows (64 positive and 416 negative).
The Isolation Forest calibration false-positive rate was 4.58%.

| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Statistical | 58 | 0 | 6 | 416 | 100% | 90.63% | 95.08% | 0% |
| Isolation Forest | 64 | 30 | 0 | 386 | 68.09% | 100% | 81.01% | 7.21% |

In this particular fixture, Isolation Forest caught more injected bursts but
also flagged seven benign high-volume windows and 23 routine windows. The
statistical baseline had higher F1. These observations are not a universal ranking.

## Limitations

Synthetic actors recur across chronological splits; generalization to entirely
new actors is not measured. Events lack real timestamps, device or IP context,
drift, correlated behavior and real incident ground truth. Single-seed performance
is descriptive, not a confidence interval; use multiple seeds and independent
authorized datasets before drawing conclusions. Latency and deployment evaluation
are future work. No serialized model is served, no traffic is scanned, and no
security response is automated.

## Patch 14 multi-seed evaluation

Run `python -m app.research_report --seeds 42 101 202 303 404` from backend
with the pinned evaluation dependencies. Each seed generates new disjoint
training, calibration and test cohorts, with the same fixed method/protocol.
The report retains each run, pooled confusion counts and rates, and the
mean, min, max and sample standard deviation across seeds. Undefined rates
are null and excluded from descriptive statistics. These are descriptive
synthetic-run statistics, not independent validation on operational security
data, confidence intervals or evidence of real-world detection efficacy.
