"""Schema normalization, data quality, leakage & imbalance audit, and feature engineering."""
from datetime import datetime, timezone
import numpy as np
import pandas as pd

CANONICAL_COLUMNS = [
    "flow_id",
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "duration_ms",
    "fwd_packets",
    "bwd_packets",
    "bytes_per_sec",
    "packets_per_sec",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "label",
]

FEATURE_COLS = [
    "src_port",
    "dst_port",
    "proto_num",
    "duration_ms",
    "fwd_packets",
    "bwd_packets",
    "bytes_per_sec",
    "packets_per_sec",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "pkt_ratio",
    "syn_ack_ratio",
]

COLUMN_ALIASES = {
    "Flow ID": "flow_id",
    "Timestamp": "timestamp",
    "Source IP": "src_ip",
    "Src IP": "src_ip",
    "Destination IP": "dst_ip",
    "Dst IP": "dst_ip",
    "Source Port": "src_port",
    "Src Port": "src_port",
    "Destination Port": "dst_port",
    "Dst Port": "dst_port",
    "Protocol": "protocol",
    "Flow Duration": "duration_ms",
    "Total Fwd Packets": "fwd_packets",
    "Total Backward Packets": "bwd_packets",
    "Flow Bytes/s": "bytes_per_sec",
    "Flow Packets/s": "packets_per_sec",
    "SYN Flag Count": "syn_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "RST Flag Count": "rst_flag_count",
    "Label": "label",
}


def normalize_schema(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize CIC-IDS2017 / UNSW-NB15 / custom CSV columns into canonical schema."""
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    rename_map = {c: COLUMN_ALIASES[c] for c in df.columns if c in COLUMN_ALIASES}
    df = df.rename(columns=rename_map)

    defaults = {
        "flow_id": [f"FL-{i:06d}" for i in range(len(df))],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": "10.0.0.1",
        "dst_ip": "192.168.1.10",
        "src_port": 0,
        "dst_port": 80,
        "protocol": "TCP",
        "duration_ms": 0.0,
        "fwd_packets": 1,
        "bwd_packets": 0,
        "bytes_per_sec": 0.0,
        "packets_per_sec": 0.0,
        "syn_flag_count": 0,
        "ack_flag_count": 0,
        "rst_flag_count": 0,
        "label": "BENIGN",
    }
    for col in CANONICAL_COLUMNS:
        if col not in df.columns:
            df[col] = defaults[col]

    numeric_cols = [
        "src_port", "dst_port", "duration_ms", "fwd_packets", "bwd_packets",
        "bytes_per_sec", "packets_per_sec", "syn_flag_count", "ack_flag_count", "rst_flag_count"
    ]
    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)

    df["protocol"] = df["protocol"].astype(str).str.upper().str.strip()
    df["label"] = df["label"].astype(str).str.strip()
    return df[CANONICAL_COLUMNS]


def audit_dataset(df: pd.DataFrame) -> dict:
    """Perform data quality, class imbalance, leakage, and label noise checks."""
    norm = normalize_schema(df)
    total = int(len(norm))
    missing_cells = int(df.isna().sum().sum())
    duplicate_rows = int(norm.duplicated(subset=["src_ip", "dst_ip", "src_port", "dst_port", "duration_ms", "fwd_packets"]).sum())

    label_counts = norm["label"].value_counts().to_dict()
    benign_count = int(label_counts.get("BENIGN", 0))
    attack_count = total - benign_count
    attack_ratio = round(attack_count / total, 4) if total > 0 else 0.0

    # Check potential leakage indicators
    leakage_warnings = []
    if duplicate_rows > 0:
        leakage_warnings.append(f"{duplicate_rows} ta takroriy flow qatori aniqlandi (train/test leakage xavfi)")
    if norm["flow_id"].nunique() < total * 0.9:
        leakage_warnings.append("flow_id ustunida ko'p takrorlanish mavjud")
    if attack_ratio < 0.05 or attack_ratio > 0.95:
        leakage_warnings.append(f"Keskin class imbalance: attack_ratio={attack_ratio:.2%}")

    # Label noise heuristic: BENIGN flows with extreme DoS packet rate
    suspicious_benign = int(((norm["label"] == "BENIGN") & (norm["packets_per_sec"] > 500)).sum())

    return {
        "row_count": total,
        "missing_cells": missing_cells,
        "duplicate_rows": duplicate_rows,
        "label_distribution": {str(k): int(v) for k, v in label_counts.items()},
        "attack_ratio": attack_ratio,
        "suspicious_label_noise": suspicious_benign,
        "leakage_warnings": leakage_warnings,
        "status": "passed" if missing_cells == 0 else "cleaned",
    }


def extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """Transform canonical telemetry rows into numeric ML feature matrix."""
    norm = normalize_schema(df)
    proto_map = {"TCP": 6, "UDP": 17, "ICMP": 1}
    feat = pd.DataFrame(index=norm.index)
    feat["src_port"] = norm["src_port"].astype(float)
    feat["dst_port"] = norm["dst_port"].astype(float)
    feat["proto_num"] = norm["protocol"].map(proto_map).fillna(0).astype(float)
    feat["duration_ms"] = norm["duration_ms"].astype(float)
    feat["fwd_packets"] = norm["fwd_packets"].astype(float)
    feat["bwd_packets"] = norm["bwd_packets"].astype(float)
    feat["bytes_per_sec"] = norm["bytes_per_sec"].astype(float)
    feat["packets_per_sec"] = norm["packets_per_sec"].astype(float)
    feat["syn_flag_count"] = norm["syn_flag_count"].astype(float)
    feat["ack_flag_count"] = norm["ack_flag_count"].astype(float)
    feat["rst_flag_count"] = norm["rst_flag_count"].astype(float)
    feat["pkt_ratio"] = norm["fwd_packets"] / (norm["bwd_packets"] + 1.0)
    feat["syn_ack_ratio"] = norm["syn_flag_count"] / (norm["ack_flag_count"] + 1.0)
    return feat[FEATURE_COLS]
