"""Edge-confidence model: logistic regression trained on hand-labelled candidate edges.

Pure Python on purpose: ~300 rows and ~20 features need no numerical library, and every
coefficient can be printed in the paper. Fitted with Newton's method (IRLS) and an L2 penalty
(intercept not penalised). Standardisation of the few non-binary features is folded in.

Evaluation (PANEL_REVIEW B6): cross-validation grouped by site (no site in both training and test
folds), Brier score, log loss, AUC, and a 10-bin reliability table, each against the baseline
"TraceMap's current fixed confidence rule" (graph.CONF). The model is used by the graph only after
it has been trained and saved (data/models/edge_model.json).
"""

from __future__ import annotations

import json
import math
import os
import random
from pathlib import Path

from ..config import REPO_ROOT

MODEL_PATH = REPO_ROOT / "data" / "models" / "edge_model.json"


def _sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


def _solve(a: list[list[float]], b: list[float]) -> list[float]:
    """Gaussian elimination with partial pivoting (small dense systems)."""
    n = len(b)
    m = [row[:] + [b[i]] for i, row in enumerate(a)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(m[r][c]))
        m[c], m[p] = m[p], m[c]
        if abs(m[c][c]) < 1e-12:
            continue
        for r in range(c + 1, n):
            f = m[r][c] / m[c][c]
            for k in range(c, n + 1):
                m[r][k] -= f * m[c][k]
    x = [0.0] * n
    for r in range(n - 1, -1, -1):
        s = m[r][n] - sum(m[r][k] * x[k] for k in range(r + 1, n))
        x[r] = s / m[r][r] if abs(m[r][r]) > 1e-12 else 0.0
    return x


class EdgeModel:
    def __init__(self, names: list[str], weights: list[float], bias: float, means: dict, scales: dict, meta: dict | None = None):
        self.names, self.weights, self.bias, self.means, self.scales = names, weights, bias, means, scales
        self.meta = meta or {}

    def _x(self, f: dict[str, float]) -> list[float]:
        return [(f.get(n, 0.0) - self.means.get(n, 0.0)) / self.scales.get(n, 1.0) for n in self.names]

    def proba(self, f: dict[str, float]) -> float:
        return _sigmoid(self.bias + sum(w * x for w, x in zip(self.weights, self._x(f))))

    def to_json(self) -> dict:
        return {"names": self.names, "weights": self.weights, "bias": self.bias, "means": self.means,
                "scales": self.scales, "meta": self.meta}

    @classmethod
    def from_json(cls, d: dict) -> "EdgeModel":
        return cls(d["names"], d["weights"], d["bias"], d["means"], d["scales"], d.get("meta"))

    def save(self, path: Path = MODEL_PATH) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_json(), indent=1), encoding="utf-8")


def load_model(path: Path = MODEL_PATH) -> EdgeModel | None:
    return EdgeModel.from_json(json.loads(path.read_text(encoding="utf-8"))) if path.exists() else None


_cache: dict = {}


def current_model() -> EdgeModel | None:
    """The trained model the graph should use, or None (no model yet, or TRACEMAP_EDGE_MODEL=0).
    TRACEMAP_EDGE_MODEL may also name another model file. Reloaded when the file changes."""
    env = os.environ.get("TRACEMAP_EDGE_MODEL", "")
    if env == "0":
        return None
    path = Path(env) if env else MODEL_PATH
    if not path.exists():
        return None
    key = (str(path), path.stat().st_mtime)
    if _cache.get("key") != key:
        _cache["key"], _cache["model"] = key, load_model(path)
    return _cache["model"]


def fit(rows: list[dict[str, float]], y: list[int], l2: float = 1.0, iters: int = 50) -> EdgeModel:
    names = sorted({k for r in rows for k in r})
    means, scales = {}, {}
    for n in names:  # standardise only non-binary features
        col = [r.get(n, 0.0) for r in rows]
        if set(col) <= {0.0, 1.0}:
            means[n], scales[n] = 0.0, 1.0
        else:
            mu = sum(col) / len(col)
            sd = math.sqrt(sum((c - mu) ** 2 for c in col) / len(col)) or 1.0
            means[n], scales[n] = mu, sd
    X = [[(r.get(n, 0.0) - means[n]) / scales[n] for n in names] for r in rows]
    d = len(names) + 1  # last = intercept
    w = [0.0] * d
    for _ in range(iters):
        p = [_sigmoid(sum(w[j] * x[j] for j in range(d - 1)) + w[-1]) for x in X]
        grad = [0.0] * d
        hess = [[0.0] * d for _ in range(d)]
        for x, pi, yi in zip(X, p, y):
            xi = x + [1.0]
            r = pi - yi
            s = max(pi * (1 - pi), 1e-9)
            for j in range(d):
                grad[j] += r * xi[j]
                for k in range(j, d):
                    hess[j][k] += s * xi[j] * xi[k]
        for j in range(d):
            for k in range(j):
                hess[j][k] = hess[k][j]
        for j in range(d - 1):  # L2 on weights, not on the intercept
            grad[j] += l2 * w[j]
            hess[j][j] += l2
        step = _solve(hess, grad)
        w = [wi - si for wi, si in zip(w, step)]
        if max(abs(s) for s in step) < 1e-8:
            break
    return EdgeModel(names, w[:-1], w[-1], means, scales, {"l2": l2, "n": len(y), "positives": sum(y)})


# ------------------------------------------------------------------------------------ evaluation

def brier(p: list[float], y: list[int]) -> float:
    return sum((pi - yi) ** 2 for pi, yi in zip(p, y)) / len(y)


def log_loss(p: list[float], y: list[int]) -> float:
    e = 1e-6
    return -sum(yi * math.log(min(max(pi, e), 1 - e)) + (1 - yi) * math.log(1 - min(max(pi, e), 1 - e)) for pi, yi in zip(p, y)) / len(y)


def auc(p: list[float], y: list[int]) -> float | None:
    """Probability that a random positive scores above a random negative (ties count half)."""
    pos = [pi for pi, yi in zip(p, y) if yi]
    neg = [pi for pi, yi in zip(p, y) if not yi]
    if not pos or not neg:
        return None
    wins = sum((a > b) + 0.5 * (a == b) for a in pos for b in neg)
    return wins / (len(pos) * len(neg))


def reliability(p: list[float], y: list[int], bins: int = 10) -> list[dict]:
    out = []
    for i in range(bins):
        lo, hi = i / bins, (i + 1) / bins
        idx = [k for k, pi in enumerate(p) if lo <= pi < hi or (i == bins - 1 and pi == 1.0)]
        if idx:
            out.append({"bin": f"{lo:.1f}-{hi:.1f}", "n": len(idx), "mean_predicted": round(sum(p[k] for k in idx) / len(idx), 3),
                        "observed": round(sum(y[k] for k in idx) / len(idx), 3)})
    return out


def grouped_folds(groups: list[str], k: int = 5, seed: int = 20261206) -> list[list[int]]:
    """Row indices per fold; all rows of one site stay in the same fold."""
    sites = sorted(set(groups))
    random.Random(seed).shuffle(sites)
    fold_of = {s: i % k for i, s in enumerate(sites)}
    folds = [[] for _ in range(k)]
    for i, g in enumerate(groups):
        folds[fold_of[g]].append(i)
    return [f for f in folds if f]


def cross_validate(rows: list[dict], y: list[int], groups: list[str], baseline: list[float],
                   k: int = 5, l2: float = 1.0) -> dict:
    pred = [0.0] * len(y)
    for test in grouped_folds(groups, k):
        ts = set(test)
        train = [i for i in range(len(y)) if i not in ts]
        if len({y[i] for i in train}) < 2:
            for i in test:
                pred[i] = sum(y[j] for j in train) / max(len(train), 1)
            continue
        m = fit([rows[i] for i in train], [y[i] for i in train], l2=l2)
        for i in test:
            pred[i] = m.proba(rows[i])

    def summary(p):
        return {"brier": round(brier(p, y), 4), "log_loss": round(log_loss(p, y), 4),
                "auc": None if auc(p, y) is None else round(auc(p, y), 3), "reliability": reliability(p, y)}
    return {"n": len(y), "positives": sum(y), "sites": len(set(groups)), "folds": k,
            "model": summary(pred), "baseline_heuristic": summary(baseline), "predictions": pred}
