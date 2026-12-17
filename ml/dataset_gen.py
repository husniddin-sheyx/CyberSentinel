"""Reproducible synthetic lab network telemetry generator (CIC-IDS2017 / UNSW-NB15 style)."""
from datetime import datetime, timedelta, timezone
import uuid
import numpy as np
import pandas as pd


ATTACK_CLASSES = ["BENIGN", "DoS_Hulk", "PortScan", "BruteForce", "Botnet_C2"]


def _make_event(rng: np.random.Generator, label: str, ts: datetime) -> dict:
    src_ip = f"10.0.{int(rng.integers(1, 5))}.{int(rng.integers(10, 240))}"
    dst_ip = f"192.168.1.{int(rng.integers(2, 30))}"
    src_port = int(rng.integers(1024, 65000))

    if label == "BENIGN":
        dst_port = int(rng.choice([80, 443, 53, 8080, 5432]))
        protocol = str(rng.choice(["TCP", "UDP"], p=[0.8, 0.2]))
        duration_ms = float(rng.uniform(12.0, 950.0))
        fwd_packets = int(rng.integers(3, 45))
        bwd_packets = int(rng.integers(2, 40))
        bytes_per_sec = float(rng.uniform(1_200, 48_000))
        packets_per_sec = float(rng.uniform(5, 85))
        syn_flag = int(rng.integers(0, 2))
        ack_flag = int(rng.integers(2, 25))
        rst_flag = 0
    elif label == "DoS_Hulk":
        dst_port = int(rng.choice([80, 443]))
        protocol = "TCP"
        duration_ms = float(rng.uniform(1200.0, 9500.0))
        fwd_packets = int(rng.integers(180, 950))
        bwd_packets = int(rng.integers(0, 15))
        bytes_per_sec = float(rng.uniform(180_000, 950_000))
        packets_per_sec = float(rng.uniform(350, 1800))
        syn_flag = int(rng.integers(25, 160))
        ack_flag = int(rng.integers(1, 15))
        rst_flag = int(rng.integers(2, 20))
    elif label == "PortScan":
        dst_port = int(rng.integers(1, 1024))
        protocol = "TCP"
        duration_ms = float(rng.uniform(1.0, 18.0))
        fwd_packets = int(rng.integers(1, 4))
        bwd_packets = int(rng.integers(0, 2))
        bytes_per_sec = float(rng.uniform(400, 4_500))
        packets_per_sec = float(rng.uniform(140, 650))
        syn_flag = int(rng.integers(1, 4))
        ack_flag = 0
        rst_flag = int(rng.integers(1, 3))
    elif label == "BruteForce":
        dst_port = int(rng.choice([22, 3389, 21]))
        protocol = "TCP"
        duration_ms = float(rng.uniform(80.0, 650.0))
        fwd_packets = int(rng.integers(18, 85))
        bwd_packets = int(rng.integers(12, 60))
        bytes_per_sec = float(rng.uniform(12_000, 65_000))
        packets_per_sec = float(rng.uniform(60, 240))
        syn_flag = int(rng.integers(4, 18))
        ack_flag = int(rng.integers(8, 40))
        rst_flag = int(rng.integers(2, 12))
    else:  # Botnet_C2
        dst_port = int(rng.choice([4444, 8443, 6667, 9001]))
        protocol = "TCP"
        duration_ms = float(rng.uniform(2500.0, 15000.0))
        fwd_packets = int(rng.integers(35, 130))
        bwd_packets = int(rng.integers(35, 140))
        bytes_per_sec = float(rng.uniform(22_000, 110_000))
        packets_per_sec = float(rng.uniform(20, 95))
        syn_flag = int(rng.integers(1, 5))
        ack_flag = int(rng.integers(20, 90))
        rst_flag = 0

    return {
        "flow_id": f"FL-{uuid.uuid4().hex[:10]}",
        "timestamp": ts.isoformat(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "duration_ms": round(duration_ms, 2),
        "fwd_packets": fwd_packets,
        "bwd_packets": bwd_packets,
        "bytes_per_sec": round(bytes_per_sec, 2),
        "packets_per_sec": round(packets_per_sec, 2),
        "syn_flag_count": syn_flag,
        "ack_flag_count": ack_flag,
        "rst_flag_count": rst_flag,
        "label": label,
    }


def generate_lab_dataset(n_rows: int = 1200, seed: int = 42) -> pd.DataFrame:
    """Generate a time-ordered lab telemetry dataset with realistic class imbalance."""
    rng = np.random.default_rng(seed)
    probs = [0.68, 0.10, 0.09, 0.07, 0.06]
    labels = rng.choice(ATTACK_CLASSES, size=n_rows, p=probs)
    base_ts = datetime.now(timezone.utc) - timedelta(minutes=n_rows)
    rows = [
        _make_event(rng, str(lbl), base_ts + timedelta(seconds=i * 30))
        for i, lbl in enumerate(labels)
    ]
    return pd.DataFrame(rows)


def generate_single_event(attack_ratio: float = 0.35) -> dict:
    """Generate one live telemetry event for streaming simulation."""
    rng = np.random.default_rng()
    if rng.random() < attack_ratio:
        label = str(rng.choice(ATTACK_CLASSES[1:]))
    else:
        label = "BENIGN"
    return _make_event(rng, label, datetime.now(timezone.utc))
