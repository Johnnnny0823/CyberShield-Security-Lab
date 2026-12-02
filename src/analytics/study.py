"""Security analytics study: simple baselines vs Isolation Forest on synthetic API telemetry.

Leakage controls:
- Each detector scores time t using only data before t (rolling windows end at t-1; EWMA state is
  updated after scoring t; Isolation Forest is fitted on a normal-only training prefix).
- Thresholds are tuned on validation seeds; metrics are reported once on disjoint test seeds.
- Normal (training) and attack periods never overlap: attacks are injected only after the training prefix.

Series (per minute): requests, error_rate, distinct_paths, auth_failures, bytes_out. Normal traffic
has a daily cycle and noise. Attack types: burst (scraping/DoS-like), slow ramp (credential
stuffing), low-and-slow exfiltration (bytes_out drift), error spike (scanner), and a
"camouflaged" attack that raises auth_failures while lowering requests (multivariate only).

Second part: the federated campaign counts (pooled vs single organisation) fed into the same
EWMA/z-score detectors, to show what the federation output adds to analytics.
"""
from __future__ import annotations

import math
import random
from typing import Dict, List, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = ["requests", "error_rate", "distinct_paths", "auth_failures", "bytes_out"]
ATTACKS = ["burst", "ramp", "exfil", "errors", "camouflage"]
TRAIN = 3 * 1440          # 3 normal days for fitting
LENGTH = 6 * 1440         # 6 days total per seed


def gen_series(seed: int) -> Tuple[np.ndarray, np.ndarray, List[Dict]]:
    rng = np.random.default_rng(seed)
    t = np.arange(LENGTH)
    day = np.sin(2 * math.pi * (t % 1440) / 1440 - math.pi / 2) * 0.5 + 1.0
    req = rng.poisson(200 * day)
    err = np.clip(rng.normal(0.02, 0.005, LENGTH), 0, 1)
    paths = rng.poisson(30 * day)
    authf = rng.poisson(2 * day)
    bytes_out = rng.gamma(20, 50 * day)
    X = np.stack([req, err, paths, authf, bytes_out], axis=1).astype(float)
    y = np.zeros(LENGTH, dtype=bool)
    events = []
    r = random.Random(seed)
    starts = sorted(r.sample(range(TRAIN + 60, LENGTH - 240, 120), 10))
    for i, s in enumerate(starts):
        kind = ATTACKS[i % len(ATTACKS)]
        dur = r.randint(20, 90)
        sl = slice(s, s + dur)
        if kind == "burst":
            X[sl, 0] *= r.uniform(1.8, 3.0); X[sl, 2] *= 1.5
        elif kind == "ramp":
            X[sl, 3] += np.linspace(1, r.uniform(10, 25), dur)
        elif kind == "exfil":
            X[sl, 4] *= r.uniform(1.4, 1.9)
        elif kind == "errors":
            X[sl, 1] += r.uniform(0.04, 0.1); X[sl, 2] *= 2.0
        elif kind == "camouflage":
            X[sl, 0] *= 0.8; X[sl, 3] += r.uniform(4, 8)
        y[sl] = True
        events.append({"kind": kind, "start": s, "duration": dur})
    return X, y, events


# ------------------------------------------------------------------ detectors (score high = anomalous)
def rolling_z(X: np.ndarray, window: int = 60) -> np.ndarray:
    """Max over features of |x_t - mean(past window)| / std(past window)."""
    n = len(X)
    c = np.vstack([np.zeros((1, X.shape[1])), np.cumsum(X, 0)])
    c2 = np.vstack([np.zeros((1, X.shape[1])), np.cumsum(X ** 2, 0)])
    out = np.zeros(n)
    for t in range(window, n):
        m = (c[t] - c[t - window]) / window
        v = np.maximum((c2[t] - c2[t - window]) / window - m ** 2, 1e-9)
        out[t] = np.max(np.abs(X[t] - m) / np.sqrt(v))
    return out


def rolling_mean_ratio(X: np.ndarray, window: int = 60) -> np.ndarray:
    """Max over features of x_t / mean(past window) (deviation ratio)."""
    n = len(X)
    c = np.vstack([np.zeros((1, X.shape[1])), np.cumsum(X, 0)])
    out = np.zeros(n)
    for t in range(window, n):
        m = np.maximum((c[t] - c[t - window]) / window, 1e-9)
        out[t] = np.max(np.abs(X[t] / m - 1))
    return out


def ewma_z(X: np.ndarray, alpha: float = 0.05) -> np.ndarray:
    m = X[0].copy()
    v = np.ones(X.shape[1])
    out = np.zeros(len(X))
    for t in range(1, len(X)):
        out[t] = np.max(np.abs(X[t] - m) / np.sqrt(v + 1e-9))
        d = X[t] - m
        m = m + alpha * d
        v = (1 - alpha) * (v + alpha * d ** 2)
    return out


def iforest(X: np.ndarray, seed: int) -> np.ndarray:
    """Fitted on the normal-only training prefix; features include time-of-day so the daily cycle is not novel."""
    tod = np.arange(len(X)) % 1440
    F = np.column_stack([X, np.sin(2 * math.pi * tod / 1440), np.cos(2 * math.pi * tod / 1440)])
    mu, sd = F[:TRAIN].mean(0), F[:TRAIN].std(0) + 1e-9
    F = (F - mu) / sd
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=seed).fit(F[:TRAIN])
    return -model.score_samples(F)


DETECTORS = {"rolling_mean": rolling_mean_ratio, "rolling_z": rolling_z, "ewma_z": ewma_z,
             "isolation_forest": iforest}


def _metrics(pred: np.ndarray, y: np.ndarray, events: List[Dict]) -> Dict[str, float]:
    tp = int((pred & y).sum()); fp = int((pred & ~y).sum()); fn = int((~pred & y).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    hit = [any(pred[e["start"]:e["start"] + e["duration"]]) for e in events]
    delay = [int(np.argmax(pred[e["start"]:e["start"] + e["duration"]])) for e, h in zip(events, hit) if h]
    return {"point_precision": round(p, 3), "point_recall": round(r, 3),
            "point_f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
            "event_recall": round(sum(hit) / len(hit), 3), "false_alarms_per_day": round(fp / ((len(y) - TRAIN) / 1440), 1),
            "mean_detection_delay_min": round(float(np.mean(delay)), 1) if delay else None,
            "per_kind_hit": {k: round(sum(h for e, h in zip(events, hit) if e["kind"] == k) /
                                      max(1, sum(1 for e in events if e["kind"] == k)), 2) for k in ATTACKS}}


def _scores(name: str, seed: int):
    X, y, ev = gen_series(seed)
    fn = DETECTORS[name]
    s = fn(X, seed) if name == "isolation_forest" else fn(X)
    return s[TRAIN:], y[TRAIN:], [{**e, "start": e["start"] - TRAIN} for e in ev]


def run_study(val_seeds=range(0, 5), test_seeds=range(100, 105), max_false_alarms_per_day: float = 5.0) -> Dict:
    """Threshold per detector: the lowest one whose validation false alarms stay under the budget
    (an operations-style constraint), then evaluate once on test seeds."""
    out = {"design": {"train_minutes_normal_only": TRAIN, "series_minutes": LENGTH, "val_seeds": list(val_seeds),
                      "test_seeds": list(test_seeds), "false_alarm_budget_per_day": max_false_alarms_per_day,
                      "note": "Synthetic telemetry. Shows relative behaviour of detectors, not field performance."},
           "detectors": {}}
    for name in DETECTORS:
        val = [_scores(name, s) for s in val_seeds]
        allneg = np.concatenate([s[~y] for s, y, _ in val])
        days = sum(len(y) for _, y, _ in val) / 1440
        k = int(max_false_alarms_per_day * days)
        th = float(np.sort(allneg)[-k - 1]) if k < len(allneg) else float(allneg.min())
        test = [_scores(name, s) for s in test_seeds]
        S = np.concatenate([s for s, _, _ in test]); Y = np.concatenate([y for _, y, _ in test])
        evs, off = [], 0
        for s, y, ev in test:
            evs += [{**e, "start": e["start"] + off} for e in ev]
            off += len(y)
        out["detectors"][name] = {"threshold": round(th, 4), **_metrics(S > th, Y, evs)}
    return out


# ------------------------------------------------------------------ federation output -> analytics
def federation_to_analytics(n_orgs: int = 10, strength: float = 2.0) -> Dict:
    """EWMA / z-score on a single organisation's counts vs the pooled (secret-shared) totals."""
    from src.federation_bridge.study_v2 import EVENT_TYPES, gen

    res = {}
    for label, seeds in (("val", range(0, 10)), ("test", range(100, 110))):
        res[label] = [gen(s, n_orgs, 48, strength) for s in seeds]

    def series(windows, mode, ti):
        return np.array([[w["counts"][0][ti]] if mode == "single" else [sum(r[ti] for r in w["counts"])]
                         for w in windows], dtype=float)

    out = {}
    for mode in ("single", "pooled"):
        for det in ("rolling_z", "ewma_z"):
            fn = rolling_z if det == "rolling_z" else ewma_z
            def collect(group):
                S, Y = [], []
                for windows in res[group]:
                    for ti, t in enumerate(EVENT_TYPES):
                        x = series(windows, mode, ti)
                        s = fn(x, 12) if det == "rolling_z" else fn(x, 0.2)
                        S += list(s[12:]); Y += [w["campaign"] == t for w in windows[12:]]
                return np.array(S), np.array(Y)
            Sv, Yv = collect("val")
            best, bf = None, -1
            for th in np.unique(np.round(Sv, 2)):
                pred = Sv > th
                tp = (pred & Yv).sum(); fp = (pred & ~Yv).sum(); fn_ = (~pred & Yv).sum()
                f = 2 * tp / (2 * tp + fp + fn_) if tp else 0
                if f > bf:
                    best, bf = th, f
            St, Yt = collect("test")
            pred = St > best
            tp = int((pred & Yt).sum()); fp = int((pred & ~Yt).sum()); fn_ = int((~pred & Yt).sum())
            p = tp / (tp + fp) if tp + fp else 0; r = tp / (tp + fn_) if tp + fn_ else 0
            out[f"{mode}/{det}"] = {"precision": round(p, 3), "recall": round(r, 3),
                                    "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}
    return {"n_orgs": n_orgs, "strength": strength, "results": out,
            "note": "Pooled totals are the values the secret-sharing round publishes (equal to plaintext sums)."}
