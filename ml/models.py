"""Multi-layer anomaly detection: Rule-based baseline, Isolation Forest, and Supervised RandomForest."""
import pickle
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from backend.config import MODELS_DIR
from ml.pipeline import FEATURE_COLS, extract_features, normalize_schema

MODEL_BUNDLE_PATH = MODELS_DIR / "cybersentinel_models.pkl"


def rule_based_predict(row: pd.Series) -> tuple[bool, str, float]:
    """Deterministic SOC heuristic baseline."""
    pps = float(row.get("packets_per_sec", 0))
    bps = float(row.get("bytes_per_sec", 0))
    syn = float(row.get("syn_flag_count", 0))
    ack = float(row.get("ack_flag_count", 0))
    dst_port = int(row.get("dst_port", 0))
    dur = float(row.get("duration_ms", 0))

    if pps > 300 and bps > 120_000 and syn >= 15:
        return True, "DoS_Hulk", 0.86
    if dur < 25 and pps > 120 and ack == 0:
        return True, "PortScan", 0.81
    if dst_port in (22, 3389, 21) and syn >= 4 and pps > 55:
        return True, "BruteForce", 0.78
    if dst_port in (4444, 8443, 6667, 9001) and dur > 2000:
        return True, "Botnet_C2", 0.83
    return False, "BENIGN", 0.15


def _binary_metrics(y_true_bin: np.ndarray, y_pred_bin: np.ndarray, y_prob: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    try:
        auc = float(roc_auc_score(y_true_bin, y_prob))
    except Exception:
        auc = 0.0
    return {
        "precision": round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "roc_auc": round(auc, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def train_and_compare_models(df: pd.DataFrame, bundle_path: Path = MODEL_BUNDLE_PATH) -> dict[str, Any]:
    """Train Isolation Forest & RandomForest on a time-ordered split and compare with rule baseline."""
    norm = normalize_schema(df)
    X = extract_features(norm)
    y_multi = norm["label"].values
    y_bin = (norm["label"] != "BENIGN").astype(int).values

    # Time-ordered 75/25 split (prevents temporal data leakage)
    split_idx = max(1, int(len(norm) * 0.75))
    X_train, X_test = X.iloc[:split_idx], X.iloc[split_idx:]
    y_train_multi, y_test_multi = y_multi[:split_idx], y_multi[split_idx:]
    y_train_bin, y_test_bin = y_bin[:split_idx], y_bin[split_idx:]
    test_norm = norm.iloc[split_idx:]

    # 1. Rule-based baseline
    rb_preds = [rule_based_predict(row) for _, row in test_norm.iterrows()]
    rb_bin = np.array([1 if p[0] else 0 for p in rb_preds])
    rb_prob = np.array([p[2] for p in rb_preds])
    rb_metrics = _binary_metrics(y_test_bin, rb_bin, rb_prob)

    # 2. Isolation Forest (trained on benign/mostly normal traffic)
    benign_mask = y_train_bin == 0
    X_if_train = X_train[benign_mask] if benign_mask.sum() >= 20 else X_train
    contamination = float(np.clip(y_train_bin.mean(), 0.05, 0.45))
    iso = IsolationForest(n_estimators=120, contamination=contamination, random_state=42)
    iso.fit(X_if_train)
    iso_raw = iso.predict(X_test)  # -1 anomaly, 1 normal
    iso_bin = (iso_raw == -1).astype(int)
    iso_scores = -iso.decision_function(X_test)
    iso_prob = (iso_scores - iso_scores.min()) / (iso_scores.max() - iso_scores.min() + 1e-9)
    iso_metrics = _binary_metrics(y_test_bin, iso_bin, iso_prob)

    # 3. Supervised Random Forest
    rf = RandomForestClassifier(
        n_estimators=140,
        max_depth=12,
        class_weight="balanced",
        random_state=42,
    )
    rf.fit(X_train, y_train_multi)
    rf_multi_pred = rf.predict(X_test)
    rf_bin = (rf_multi_pred != "BENIGN").astype(int)
    classes = list(rf.classes_)
    if "BENIGN" in classes:
        benign_idx = classes.index("BENIGN")
        rf_prob = 1.0 - rf.predict_proba(X_test)[:, benign_idx]
    else:
        rf_prob = np.ones(len(X_test))
    rf_metrics = _binary_metrics(y_test_bin, rf_bin, rf_prob)

    # Baseline feature stats for drift monitoring
    baseline_stats = {
        col: {"mean": float(X_train[col].mean()), "std": float(X_train[col].std() + 1e-6)}
        for col in ["bytes_per_sec", "packets_per_sec", "duration_ms", "syn_flag_count"]
    }

    bundle = {
        "iso": iso,
        "rf": rf,
        "feature_cols": FEATURE_COLS,
        "baseline_stats": baseline_stats,
        "metrics": {
            "rule_based": rb_metrics,
            "isolation_forest": iso_metrics,
            "supervised_rf": rf_metrics,
        },
    }
    with open(bundle_path, "wb") as f:
        pickle.dump(bundle, f)

    return bundle


def load_model_bundle(bundle_path: Path = MODEL_BUNDLE_PATH) -> dict[str, Any] | None:
    if not bundle_path.exists():
        return None
    with open(bundle_path, "rb") as f:
        return pickle.load(f)


def score_single_event(event: dict, bundle: dict[str, Any] | None) -> dict:
    """Run multi-layer inference (Rule + Isolation Forest + Supervised RF) on one telemetry event."""
    df = pd.DataFrame([event])
    norm = normalize_schema(df)
    row = norm.iloc[0]
    rb_anom, rb_label, rb_conf = rule_based_predict(row)

    if bundle is None:
        return {
            "predicted_label": rb_label if rb_anom else "BENIGN",
            "is_anomaly": rb_anom,
            "anomaly_score": round(rb_conf, 4),
            "model_confidence": round(rb_conf, 4),
            "layer_votes": {"rule_based": rb_label},
        }

    X = extract_features(norm)
    iso: IsolationForest = bundle["iso"]
    rf: RandomForestClassifier = bundle["rf"]

    iso_pred = int(iso.predict(X)[0]) == -1
    rf_label = str(rf.predict(X)[0])
    rf_probs = rf.predict_proba(X)[0]
    rf_conf = float(np.max(rf_probs))
    classes = list(rf.classes_)
    attack_prob = float(1.0 - rf_probs[classes.index("BENIGN")]) if "BENIGN" in classes else rf_conf

    # Combine layers: supervised RF + Isolation Forest + Rule-based confirmation
    is_anomaly = (rf_label != "BENIGN") or (iso_pred and rb_anom)
    if rf_label != "BENIGN":
        final_label = rf_label
    elif rb_anom:
        final_label = rb_label
    elif iso_pred:
        final_label = "Anomalous_Flow"
    else:
        final_label = "BENIGN"

    combined_score = round(float(0.65 * attack_prob + 0.2 * (1.0 if iso_pred else 0.0) + 0.15 * rb_conf), 4)
    return {
        "predicted_label": final_label,
        "is_anomaly": bool(is_anomaly),
        "anomaly_score": combined_score,
        "model_confidence": round(rf_conf, 4),
        "layer_votes": {
            "rule_based": rb_label,
            "isolation_forest": "ANOMALY" if iso_pred else "NORMAL",
            "supervised_rf": rf_label,
        },
    }


def compute_drift_metrics(recent_events: list[dict], bundle: dict[str, Any] | None) -> dict:
    """Compute simple z-score feature drift against training baseline."""
    if not bundle or not recent_events:
        return {"status": "insufficient_data", "drift_score": 0.0, "features": {}}
    df = pd.DataFrame(recent_events)
    baseline = bundle.get("baseline_stats", {})
    feature_drifts = {}
    z_values = []
    for col, stats in baseline.items():
        if col in df.columns:
            cur_mean = float(pd.to_numeric(df[col], errors="coerce").fillna(0).mean())
            z = abs(cur_mean - stats["mean"]) / stats["std"]
            feature_drifts[col] = round(float(z), 3)
            z_values.append(z)
    overall = round(float(np.mean(z_values)) if z_values else 0.0, 3)
    status = "normal" if overall < 1.5 else ("warning" if overall < 3.0 else "drift_detected")
    return {"status": status, "drift_score": overall, "features": feature_drifts}
