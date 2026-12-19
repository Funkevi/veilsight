"""Detectors: an unsupervised baseline plus an optional supervised classifier.

* The anomaly model (Isolation Forest) learns what normal traffic on *this*
  network looks like, so it can flag C2 it has never seen.
* The supervised model (gradient-boosted trees) is trained only when labelled
  attacks are available (lab captures, CIC-IDS). It is sharper on known
  behaviour and names the attack type.

Risk = max(P(attack), novelty_weight x anomaly tail), so a known attack is
caught by the classifier and an unknown one can still be caught as an outlier.
"""
from __future__ import annotations

import pickle
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest

from . import drift
from .features import CHANNEL_FEATURES, DNS_FEATURES

FEATURES = {"channel": CHANNEL_FEATURES, "dns": DNS_FEATURES}

# Features an attacker controls cheaply: the TLS ClientHello (copy a browser
# with uTLS), the SNI and a valid certificate. During supervised training,
# attack rows are duplicated with these columns swapped for values from random
# benign rows, so the model cannot learn "rare fingerprint = attack" alone and
# must also use the timing, size and volume behaviour.
SPOOFABLE = {
    "channel": ["ja4_n_ciphers", "ja4_n_ext", "ja4_no_alpn", "ja4_prevalence", "ja4_distinct",
                "tls_legacy", "sni_missing", "sni_is_ip", "sni_entropy", "cert_invalid"],
    "dns": [],
}


def augment_spoofed(X: pd.DataFrame, y: np.ndarray, kind: str, rng: np.random.Generator,
                    copies: int = 2) -> tuple[pd.DataFrame, np.ndarray]:
    cols = [c for c in SPOOFABLE.get(kind, []) if c in X]
    attack, benign = X[y == 1], X[y == 0]
    if not cols or attack.empty or benign.empty:
        return X, y
    fakes = []
    for _ in range(copies):
        f = attack.copy()
        donors = benign.iloc[rng.integers(0, len(benign), len(f))]
        f[cols] = donors[cols].to_numpy()
        fakes.append(f)
    return pd.concat([X, *fakes], ignore_index=True), np.concatenate([y, np.ones(len(attack) * copies, int)])


def name_attack(r: dict, kind: str) -> str:
    """Transparent rules that name the behaviour once the models say 'malicious'."""
    g = lambda k, d=0.0: d if r.get(k) is None or r.get(k) != r.get(k) else r.get(k)  # noqa: E731 (NaN-safe)
    if kind == "dns":
        if g("nxdomain_frac") >= 0.5 and g("unique_sub_log") < 0.5:
            return "dga"
        return "dns_tunnel"
    if g("orig_bytes") >= 10 * 2**20 and g("out_in_ratio_log") >= 1.5:
        return "exfiltration"
    if g("beacon_score") >= 0.5 or g("n_conns", 0) >= 4:
        return "c2_beacon"
    return "anomaly"


@dataclass
class Detector:
    kind: str
    novelty_weight: float = 0.8
    target_fpr: float = 0.001     # share of baseline entities the anomaly path alone may flag
    threshold: float = 0.5
    anomaly_tail_start: float = 0.99
    seed: int = 7
    features: list[str] = field(default_factory=list)
    medians: dict[str, float] = field(default_factory=dict)
    iqr: dict[str, float] = field(default_factory=dict)
    iforest: IsolationForest | None = None
    train_scores: np.ndarray | None = None
    clf: HistGradientBoostingClassifier | None = None
    typer: HistGradientBoostingClassifier | None = None
    single_attack_type: str | None = None
    reference: dict | None = None
    reservoir: pd.DataFrame | None = None
    version: int = 0
    drop_features: list[str] = field(default_factory=list)  # for ablations
    p_threshold: float = 0.5   # P(attack) that maps to the alert threshold; learned out-of-fold
    calibration: dict = field(default_factory=dict)

    # ---- helpers -------------------------------------------------------
    def matrix(self, df: pd.DataFrame) -> pd.DataFrame:
        X = df.reindex(columns=self.features).astype(float)
        return X.fillna(pd.Series(self.medians)).fillna(0.0)

    def _anomaly_pct(self, X: pd.DataFrame) -> np.ndarray:
        s = -self.iforest.score_samples(X)  # higher = more anomalous
        return np.searchsorted(self.train_scores, s, side="right") / len(self.train_scores)

    # ---- training ------------------------------------------------------
    def _new_clf(self) -> HistGradientBoostingClassifier:
        # max_features < 1 gives every split a random subset of features (as in
        # a random forest), so the model cannot lean on one or two shortcut
        # features and spreads its evidence across timing, volume and TLS.
        return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, max_features=0.35,
                                              min_samples_leaf=10, l2_regularization=1.0,
                                              random_state=self.seed)

    def _calibrate(self, X: pd.DataFrame, y: np.ndarray, groups) -> None:
        """Learn the alert cut-off on P(attack) from out-of-fold predictions.

        Folds hold out whole captures (or sites, or days), so the scores
        mimic traffic the model has never seen; probabilities on such data
        come out lower than on training rows, and a fixed 0.5 would miss most
        of it. The cut-off is the lowest value that keeps the out-of-fold
        false-positive rate at or below ``target_fpr``.
        """
        from sklearn.model_selection import GroupKFold
        self.p_threshold, self.calibration = 0.5, {"method": "default 0.5 (fewer than 3 groups)"}
        if groups is None:
            return
        groups = np.asarray(groups)
        pos_groups = np.unique(groups[y == 1])
        if len(np.unique(groups)) < 3 or len(pos_groups) < 2:
            return
        k = min(5, len(np.unique(groups)))
        oof = np.full(len(y), np.nan)
        for tr, te in GroupKFold(n_splits=k).split(X, y, groups):
            if y[tr].sum() < 5 or y[tr].sum() == len(tr):
                continue
            Xa, ya = augment_spoofed(X.iloc[tr].reset_index(drop=True), y[tr], self.kind,
                                     np.random.default_rng(self.seed))
            w = np.where(ya == 1, (len(ya) - ya.sum()) / ya.sum(), 1.0)
            oof[te] = self._new_clf().fit(Xa, ya, sample_weight=w).predict_proba(X.iloc[te])[:, 1]
        ok = ~np.isnan(oof)
        ben = oof[ok & (y == 0)]
        if len(ben) < 50:
            return
        t = float(np.quantile(ben, 1 - self.target_fpr, method="higher"))
        self.p_threshold = float(np.clip(t * 1.5 + 1e-6, 1e-4, 0.5))  # 1.5x margin over the OOF benign quantile
        att = oof[ok & (y == 1)]
        self.calibration = {"method": f"GroupKFold({k}) out-of-fold", "p_threshold": round(self.p_threshold, 4),
                            "oof_recall": round(float((att >= self.p_threshold).mean()), 4) if len(att) else None,
                            "oof_fpr": round(float((ben >= self.p_threshold).mean()), 5)}

    def _p_to_risk(self, p: np.ndarray) -> np.ndarray:
        """Piecewise-linear map so that p_threshold lands exactly on the alert threshold."""
        t, a = self.p_threshold, self.threshold
        return np.where(p < t, p / t * a, a + (p - t) / (1 - t) * (1 - a))

    def fit(self, df: pd.DataFrame, labels: pd.Series | None = None, groups=None) -> "Detector":
        self.features = [f for f in FEATURES[self.kind] if f not in self.drop_features]
        raw = df.reindex(columns=self.features).astype(float)
        benign_mask = (labels == "benign").to_numpy() if labels is not None else np.ones(len(df), bool)
        base = raw[benign_mask]
        self.medians = base.median().fillna(0.0).to_dict()
        q = base.quantile([0.25, 0.75])
        self.iqr = (q.loc[0.75] - q.loc[0.25]).replace(0, np.nan).fillna(base.std()).fillna(1.0).replace(0, 1.0).to_dict()

        X = self.matrix(df)
        Xb = X[benign_mask]
        self.iforest = IsolationForest(n_estimators=300, max_samples=min(512, len(Xb)),
                                       random_state=self.seed).fit(Xb)
        self.train_scores = np.sort(-self.iforest.score_samples(Xb))
        # Place the anomaly tail so that an entity needs to be rarer than
        # (1 - target_fpr) of the baseline before the anomaly path alone can
        # reach the alert threshold.
        need = min(self.threshold / self.novelty_weight, 0.999)
        alert_pct = 1 - self.target_fpr
        self.anomaly_tail_start = float(np.clip((alert_pct - need) / (1 - need), 0.5, 0.9999))

        self.clf = self.typer = None
        if labels is not None:
            y = (labels != "benign").astype(int).to_numpy()
            if 0 < y.sum() < len(y) and y.sum() >= 5:
                Xa, ya = augment_spoofed(X.reset_index(drop=True), y, self.kind,
                                         np.random.default_rng(self.seed))
                w = np.where(ya == 1, (len(ya) - ya.sum()) / ya.sum(), 1.0)
                # max_features < 1 gives every split a random subset of features
                # (as in a random forest), so the model cannot lean on one or two
                # shortcut features and spreads its evidence across timing,
                # volume, prevalence and TLS.
                self.clf = self._new_clf().fit(Xa, ya, sample_weight=w)
                self._calibrate(X.reset_index(drop=True), y, groups)
                attacks = labels[labels != "benign"]
                counts = attacks.value_counts()
                common = counts[counts >= 5].index
                if len(common) > 1:  # classes with too few examples are named by rule instead
                    keep = attacks.isin(common).to_numpy()
                    self.typer = HistGradientBoostingClassifier(max_iter=200, random_state=self.seed,
                                                                class_weight="balanced")
                    self.typer.fit(X[y == 1][keep], attacks.to_numpy()[keep])
        self.single_attack_type = None
        self.reference = drift.reference(Xb)
        keep = df.assign(label=labels.values if labels is not None else "benign")
        self.reservoir = keep.sample(min(len(keep), 50_000), random_state=self.seed)
        self.version += 1
        return self

    # ---- scoring -------------------------------------------------------
    def score(self, df: pd.DataFrame) -> pd.DataFrame:
        out = df.copy()
        if df.empty:
            for c in ("anomaly", "p_attack", "risk", "predicted", "alert"):
                out[c] = []
            return out
        X = self.matrix(df)
        anomaly = self._anomaly_pct(X)
        tail = np.clip((anomaly - self.anomaly_tail_start) / (1 - self.anomaly_tail_start), 0, 1)
        p = self.clf.predict_proba(X)[:, 1] if self.clf is not None else np.zeros(len(X))
        out["anomaly"] = anomaly
        out["p_attack"] = p
        out["risk"] = np.maximum(self._p_to_risk(p), self.novelty_weight * tail)
        pred = np.array([name_attack(r, self.kind) for r in df.to_dict("records")], dtype=object)
        if self.typer is not None:
            proba = self.typer.predict_proba(X)
            confident = proba.max(axis=1) >= 0.8
            pred = np.where(confident, self.typer.classes_[proba.argmax(axis=1)], pred)
        out["predicted"] = np.where(p >= self.p_threshold, pred, np.where(tail > 0, "anomaly", "benign"))
        out["alert"] = out["risk"] >= self.threshold
        return out

    # ---- persistence ---------------------------------------------------
    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(self, fh)

    @staticmethod
    def load(path: str | Path) -> "Detector":
        # Pickle runs code on load: only load model files you produced yourself.
        with open(path, "rb") as fh:
            return pickle.load(fh)
