"""
Synthetic Demonstration Dataset Generator for DDoS Sentinel AI.

Creates a CIC-IDS2017 / CIC-DDoS2019-inspired network flow dataset (`sample_dataset.csv`)
with realistic traffic profiles (BENIGN and DDoS), overlapping edge cases, missing values,
infinite values, and duplicate rows so the preprocessing pipeline performs genuine data cleaning.

NOTE: This is a clearly labelled synthetic demonstration dataset for academic use.
For real benchmark experiments, download CIC-IDS2017 or CIC-DDoS2019 from the
Canadian Institute for Cybersecurity (UNB) and place the CSV inside `dataset/`.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
import numpy as np
import pandas as pd


def generate_synthetic_dataset(
    output_path: str,
    n_samples: int = 2500,
    seed: int = 42,
) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    n_normal = int(n_samples * 0.54)
    n_ddos = n_samples - n_normal

    base_time = datetime(2026, 12, 1, 9, 0, 0)

    def random_ips(count: int, pool_type: str) -> list[str]:
        if pool_type == "internal":
            return [f"192.168.{rng.integers(1, 5)}.{rng.integers(10, 240)}" for _ in range(count)]
        if pool_type == "attacker":
            botnet_prefixes = ["45.155.205", "185.220.101", "103.149.86", "194.26.135", "91.240.118", "172.98.193"]
            return [f"{rng.choice(botnet_prefixes)}.{rng.integers(2, 250)}" for _ in range(count)]
        return [f"10.0.{rng.integers(0, 4)}.{rng.integers(2, 60)}" for _ in range(count)]

    # --- BENIGN TRAFFIC (Web browsing, API calls, file transfers, video streams) ---
    normal_ports = rng.choice([80, 443, 22, 53, 8080, 3306, 5432], size=n_normal, p=[0.28, 0.42, 0.06, 0.12, 0.06, 0.03, 0.03])
    normal_protocols = rng.choice(["TCP", "UDP", "HTTP", "HTTPS"], size=n_normal, p=[0.42, 0.16, 0.14, 0.28])

    # Include 22% high-throughput benign traffic (downloads/streaming/API bursts) to create realistic non-linear overlap
    is_burst_normal = rng.random(n_normal) < 0.22
    normal_duration = np.where(
        is_burst_normal,
        rng.integers(45_000, 900_000, size=n_normal),
        rng.integers(40_000, 8_000_000, size=n_normal),
    )
    normal_fwd_pkts = np.where(
        is_burst_normal,
        rng.integers(45, 280, size=n_normal),
        rng.integers(3, 55, size=n_normal),
    )
    normal_bwd_pkts = np.where(
        is_burst_normal,
        np.maximum(1, (normal_fwd_pkts * rng.uniform(0.15, 0.9, size=n_normal)).astype(int)),
        np.maximum(1, (normal_fwd_pkts * rng.uniform(0.6, 1.5, size=n_normal)).astype(int)),
    )
    normal_pkt_mean = np.where(
        is_burst_normal,
        rng.uniform(220, 1180, size=n_normal),
        rng.uniform(68, 650, size=n_normal),
    )
    normal_pkt_max = normal_pkt_mean * rng.uniform(1.15, 1.85, size=n_normal)
    normal_fwd_len = normal_fwd_pkts * normal_pkt_mean
    normal_bwd_len = normal_bwd_pkts * rng.uniform(120, 1100, size=n_normal)

    dur_sec_norm = np.maximum(normal_duration / 1_000_000.0, 0.001)
    normal_pps = (normal_fwd_pkts + normal_bwd_pkts) / dur_sec_norm
    normal_bps = (normal_fwd_len + normal_bwd_len) / dur_sec_norm
    normal_iat_mean = normal_duration / np.maximum(normal_fwd_pkts + normal_bwd_pkts - 1, 1)
    normal_iat_std = normal_iat_mean * rng.uniform(0.15, 0.95, size=n_normal)
    normal_syn = np.where(
        is_burst_normal,
        rng.choice([1, 2, 4, 6], size=n_normal, p=[0.45, 0.35, 0.12, 0.08]),
        rng.choice([0, 1, 2], size=n_normal, p=[0.35, 0.58, 0.07]),
    )
    normal_ack = np.maximum(1, (normal_fwd_pkts * rng.uniform(0.35, 0.95, size=n_normal)).astype(int))
    normal_avg_pkt = (normal_fwd_len + normal_bwd_len) / np.maximum(normal_fwd_pkts + normal_bwd_pkts, 1)
    normal_init_win = np.where(
        is_burst_normal,
        rng.choice([4096, 8192, 16384, 29200, 64240], size=n_normal),
        rng.choice([8192, 16384, 29200, 64240, 65535], size=n_normal),
    )

    normal_df = pd.DataFrame({
        "Source IP": random_ips(n_normal, "internal"),
        "Destination IP": random_ips(n_normal, "server"),
        "Protocol": normal_protocols,
        "Timestamp": [(base_time + timedelta(seconds=int(i * 3 + rng.integers(0, 3)))).strftime("%Y-%m-%d %H:%M:%S") for i in range(n_normal)],
        "Destination Port": normal_ports,
        "Flow Duration": normal_duration,
        "Total Fwd Packets": normal_fwd_pkts,
        "Total Backward Packets": normal_bwd_pkts,
        "Total Length of Fwd Packets": np.round(normal_fwd_len, 2),
        "Total Length of Bwd Packets": np.round(normal_bwd_len, 2),
        "Fwd Packet Length Max": np.round(normal_pkt_max, 2),
        "Fwd Packet Length Mean": np.round(normal_pkt_mean, 2),
        "Flow Bytes/s": np.round(normal_bps, 2),
        "Flow Packets/s": np.round(normal_pps, 2),
        "Flow IAT Mean": np.round(normal_iat_mean, 2),
        "Flow IAT Std": np.round(normal_iat_std, 2),
        "SYN Flag Count": normal_syn,
        "ACK Flag Count": normal_ack,
        "Average Packet Size": np.round(normal_avg_pkt, 2),
        "Init_Win_bytes_forward": normal_init_win,
        "Label": "BENIGN",
    })

    # --- DDOS TRAFFIC (SYN Flood, UDP Flood, HTTP Flood, Low-and-Slow / Edge cases) ---
    attack_profiles = rng.choice(["SYN", "UDP", "HTTP", "SLOW"], size=n_ddos, p=[0.32, 0.28, 0.25, 0.15])
    ddos_ports = np.where(attack_profiles == "UDP", rng.choice([53, 123, 1900, 80], size=n_ddos), rng.choice([80, 443, 8080], size=n_ddos))
    ddos_protocols = np.where(
        attack_profiles == "UDP",
        "UDP",
        np.where(attack_profiles == "HTTP", "HTTP", "TCP"),
    )

    ddos_duration = np.where(
        attack_profiles == "SLOW",
        rng.integers(300_000, 3_500_000, size=n_ddos),
        rng.integers(2_500, 320_000, size=n_ddos),
    )
    ddos_fwd_pkts = np.where(
        attack_profiles == "SLOW",
        rng.integers(28, 120, size=n_ddos),
        rng.integers(60, 850, size=n_ddos),
    )
    ddos_bwd_pkts = np.where(
        attack_profiles == "HTTP",
        rng.integers(2, 26, size=n_ddos),
        np.where(attack_profiles == "SLOW", rng.integers(4, 30, size=n_ddos), rng.integers(0, 5, size=n_ddos)),
    )
    ddos_pkt_mean = np.where(
        attack_profiles == "UDP",
        rng.uniform(512, 1420, size=n_ddos),
        np.where(attack_profiles == "HTTP", rng.uniform(220, 680, size=n_ddos), rng.uniform(40, 180, size=n_ddos)),
    )
    ddos_pkt_max = ddos_pkt_mean * rng.uniform(1.02, 1.35, size=n_ddos)
    ddos_fwd_len = ddos_fwd_pkts * ddos_pkt_mean
    ddos_bwd_len = ddos_bwd_pkts * rng.uniform(40, 360, size=n_ddos)

    dur_sec_ddos = np.maximum(ddos_duration / 1_000_000.0, 0.0005)
    ddos_pps = (ddos_fwd_pkts + ddos_bwd_pkts) / dur_sec_ddos
    ddos_bps = (ddos_fwd_len + ddos_bwd_len) / dur_sec_ddos
    ddos_iat_mean = ddos_duration / np.maximum(ddos_fwd_pkts + ddos_bwd_pkts - 1, 1)
    ddos_iat_std = ddos_iat_mean * rng.uniform(0.02, 0.45, size=n_ddos)
    ddos_syn = np.where(
        attack_profiles == "SYN",
        np.maximum(6, (ddos_fwd_pkts * rng.uniform(0.55, 1.0, size=n_ddos)).astype(int)),
        rng.integers(1, 7, size=n_ddos),
    )
    ddos_ack = np.where(
        attack_profiles == "SYN",
        rng.integers(0, 5, size=n_ddos),
        rng.integers(2, 35, size=n_ddos),
    )
    ddos_avg_pkt = (ddos_fwd_len + ddos_bwd_len) / np.maximum(ddos_fwd_pkts + ddos_bwd_pkts, 1)
    ddos_init_win = np.where(
        attack_profiles == "UDP",
        0,
        rng.choice([0, 512, 1024, 4096, 8192, 16384], size=n_ddos),
    )

    ddos_df = pd.DataFrame({
        "Source IP": random_ips(n_ddos, "attacker"),
        "Destination IP": random_ips(n_ddos, "server"),
        "Protocol": ddos_protocols,
        "Timestamp": [(base_time + timedelta(seconds=int(i * 2 + rng.integers(0, 2)))).strftime("%Y-%m-%d %H:%M:%S") for i in range(n_ddos)],
        "Destination Port": ddos_ports,
        "Flow Duration": ddos_duration,
        "Total Fwd Packets": ddos_fwd_pkts,
        "Total Backward Packets": ddos_bwd_pkts,
        "Total Length of Fwd Packets": np.round(ddos_fwd_len, 2),
        "Total Length of Bwd Packets": np.round(ddos_bwd_len, 2),
        "Fwd Packet Length Max": np.round(ddos_pkt_max, 2),
        "Fwd Packet Length Mean": np.round(ddos_pkt_mean, 2),
        "Flow Bytes/s": np.round(ddos_bps, 2),
        "Flow Packets/s": np.round(ddos_pps, 2),
        "Flow IAT Mean": np.round(ddos_iat_mean, 2),
        "Flow IAT Std": np.round(ddos_iat_std, 2),
        "SYN Flag Count": ddos_syn,
        "ACK Flag Count": ddos_ack,
        "Average Packet Size": np.round(ddos_avg_pkt, 2),
        "Init_Win_bytes_forward": ddos_init_win,
        "Label": "DDoS",
    })

    df = pd.concat([normal_df, ddos_df], ignore_index=True)

    # Inject mild sensor noise on numeric columns so models generalize rather than memorize
    numeric_cols = [
        "Flow Duration", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std"
    ]
    for col in numeric_cols:
        jitter = rng.normal(1.0, 0.04, size=len(df))
        df[col] = np.round(np.maximum(0.0, df[col] * jitter), 2)

    # Inject ~35 missing values and ~15 infinite values so preprocessing genuinely cleans them
    nan_indices = rng.choice(len(df), size=35, replace=False)
    nan_cols = rng.choice(["Flow Bytes/s", "Flow Packets/s", "Flow IAT Std", "Average Packet Size"], size=35)
    for idx, col in zip(nan_indices, nan_cols):
        df.loc[idx, col] = np.nan

    inf_indices = rng.choice(len(df), size=15, replace=False)
    inf_cols = rng.choice(["Flow Bytes/s", "Flow Packets/s"], size=15)
    for idx, col in zip(inf_indices, inf_cols):
        df.loc[idx, col] = np.inf

    # Add 25 exact duplicate rows to test deduplication
    dups = df.sample(n=25, random_state=seed)
    df = pd.concat([df, dups], ignore_index=True)

    # Shuffle dataset
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)
    return df


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(__file__), "sample_dataset.csv")
    generated = generate_synthetic_dataset(out)
    print(f"Generated synthetic demonstration dataset: {out} ({len(generated)} rows, {len(generated.columns)} columns)")
