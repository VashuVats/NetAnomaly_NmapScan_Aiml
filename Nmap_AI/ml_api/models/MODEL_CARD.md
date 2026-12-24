# NetAnomaly model card

This file is made by `train.py`. Do not edit it by hand.

- **Trained:** 2026-12-24 20:30:41 on `KDD+.txt` (nslkdd)
- **Split:** Official split: the first 125,973 rows of KDD+.txt are KDDTrain+ (training), the last 22,544 rows are KDDTest+ (testing).
- **Rows:** 125,973 train, 22,544 test
- **Features:** 26, all computable from a Zeek conn.log
- **Unusual-traffic detector trained on:** 53,874 normal connections from the training data

## Results

"Accuracy" is the share of test connections given the right one of the 5 classes. "Attack vs normal" is the same, counting only whether an alert was raised or not. "Alert precision" is the share of alerts that were real attacks. "False alarms" is the share of normal connections that got an alert. "Attacks caught" is the share of attack connections that got any alert.

| Model | Accuracy | Macro F1 | Weighted precision | Attack vs normal | Alert precision | False alarms | Attacks caught |
|---|---|---|---|---|---|---|---|
| Random Forest, random split of training data (the old way, misleading) | 99.9% | 84.9% | 99.9% | 99.9% | 99.9% | 0.1% | 99.8% |
| Random Forest, real test set | 76.1% | 51.8% | 82.1% | 77.2% | 96.9% | 2.6% | 62.0% |
| LightGBM, real test set | 79.1% | 58.5% | 83.4% | 80.7% | 96.9% | 2.9% | 68.3% |
| LightGBM + calibration, real test set | 77.1% | 53.8% | 82.4% | 78.4% | 96.9% | 2.7% | 64.1% |
| LightGBM + alert threshold, real test set | 82.8% | 64.6% | 85.0% | 86.3% | 96.5% | 3.7% | 78.8% |

**The app uses: LightGBM + alert threshold.**

### Alert threshold

New attack types often look "a bit" normal: the classifier still picks Normal, but it is less sure than it is for real normal traffic. So a connection is only called Normal when the classifier is at least as sure as it is for 99% of normal training connections it did not see (5-fold, out-of-fold). Otherwise it gets the most likely attack class. The threshold (Normal log-odds margin 3.00) is picked from the training data only; the test set is never used to choose it. Change it with `--false-alarm-budget` (0 turns it off).

The same model with other budgets (each threshold picked from training data the same way):

| Budget | Accuracy | Macro F1 | Attack vs normal | Alert precision | False alarms | Attacks caught |
|---|---|---|---|---|---|---|
| 0.1% | 79.1% | 58.5% | 80.7% | 96.9% | 2.9% | 68.3% |
| 0.25% | 81.1% | 61.9% | 83.1% | 96.8% | 3.2% | 72.7% |
| 0.5% | 82.1% | 63.4% | 84.5% | 96.7% | 3.4% | 75.3% |
| 1% | 82.8% | 64.6% | 86.3% | 96.5% | 3.7% | 78.8% |
| 2% | 83.9% | 66.2% | 89.9% | 96.3% | 4.4% | 85.5% |
| 3% | 83.5% | 66.8% | 90.7% | 93.7% | 7.9% | 89.7% |

### Each class (LightGBM + alert threshold, real test set)

| Class | Precision | Recall | F1 | Rows in test |
|---|---|---|---|---|
| Normal | 77.5% | 96.3% | 85.9% | 9,711 |
| DoS | 95.8% | 85.7% | 90.4% | 7,458 |
| Probe | 71.2% | 84.5% | 77.3% | 2,421 |
| R2L | 96.6% | 30.6% | 46.5% | 2,754 |
| U2R | 52.7% | 14.5% | 22.8% | 200 |

### Confusion matrix (rows = real class, columns = predicted)

| | Normal | DoS | Probe | R2L | U2R |
|---|---|---|---|---|---|
| **Normal** | 9,350 | 93 | 243 | 17 | 8 |
| **DoS** | 576 | 6,388 | 492 | 2 | 0 |
| **Probe** | 182 | 186 | 2,047 | 6 | 0 |
| **R2L** | 1,844 | 4 | 45 | 843 | 18 |
| **U2R** | 119 | 0 | 47 | 5 | 29 |

### Confidence

Calibration error before calibration: 17.6%, after: 19.7% (lower is better). Calibration is fitted on held-out training rows, so it cannot fix the shift between the KDD training and test sets. Use `--calibrate` to turn it on anyway.

### Unusual-traffic detector (Isolation Forest)

- Normal test connections flagged as unusual: 1.3%
- Attack test connections flagged as unusual: 55.8%
- Attacks the classifier missed: 2,721, of which the detector flagged 282
- Classifier and detector together: catch 81.0% of attacks with 3.9% false alarms

## Limits

- NSL-KDD traffic is from 1998-99. Modern traffic looks different, so expect more false alarms on a real network. Train the unusual-traffic detector on your own normal traffic with `--baseline-conn` to reduce them.
- The KDD test set has attack types that are not in the training set on purpose. That is why R2L and U2R recall is low.
- Only connection-level features are used. Attacks that look like normal connections (for example many web attacks) need payload inspection, such as Suricata.

## Versions

```
{
  "python": "3.13.18",
  "scikit-learn": "1.10.0",
  "lightgbm": "4.7.0",
  "pandas": "3.1.2",
  "numpy": "2.5.5"
}
```
