"""
Simulated Network Traffic Generator for DDoS Sentinel AI (SIMULATION MODE).

Generates realistic synthetic network traffic flow samples (both normal and
suspicious attack patterns) in Python for live SOC dashboard demonstration.
Does NOT transmit packets or launch any real network traffic or DDoS attacks.
"""

from __future__ import annotations

from datetime import datetime
import numpy as np
import pandas as pd


NORMAL_IPS = [
    "192.168.1.14", "192.168.1.27", "192.168.2.42",
    "192.168.2.88", "192.168.3.19", "192.168.4.53",
]
BOTNET_IPS = [
    "45.155.205.94", "185.220.101.47", "103.149.86.112",
    "194.26.135.76", "91.240.118.210", "172.98.193.39",
]
TARGET_SERVERS = ["10.0.1.10", "10.0.1.25", "10.0.2.15"]


def generate_simulated_traffic_batch(
    batch_size: int = 6,
    attack_probability: float = 0.35,
) -> pd.DataFrame:
    """
    Create a small batch of simulated network flow feature rows clearly tagged
    for SIMULATION MODE live monitoring.
    """
    rng = np.random.default_rng()
    rows = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for _ in range(batch_size):
        is_attack = rng.random() < attack_probability
        if not is_attack:
            port = int(rng.choice([80, 443, 53, 22, 8080]))
            proto = str(rng.choice(["TCP", "HTTPS", "UDP", "HTTP"], p=[0.4, 0.3, 0.15, 0.15]))
            duration = int(rng.integers(55_000, 4_200_000))
            fwd_pkts = int(rng.integers(4, 48))
            bwd_pkts = int(max(1, fwd_pkts * rng.uniform(0.7, 1.4)))
            pkt_mean = float(rng.uniform(75, 680))
            pkt_max = float(pkt_mean * rng.uniform(1.1, 1.8))
            fwd_len = fwd_pkts * pkt_mean
            bwd_len = bwd_pkts * float(rng.uniform(110, 950))
            dur_s = max(duration / 1_000_000.0, 0.001)
            pps = (fwd_pkts + bwd_pkts) / dur_s
            bps = (fwd_len + bwd_len) / dur_s
            iat_mean = duration / max(fwd_pkts + bwd_pkts - 1, 1)
            iat_std = iat_mean * float(rng.uniform(0.25, 0.85))
            syn_cnt = int(rng.choice([0, 1]))
            ack_cnt = int(max(1, fwd_pkts * rng.uniform(0.5, 0.95)))
            avg_pkt = (fwd_len + bwd_len) / max(fwd_pkts + bwd_pkts, 1)
            init_win = int(rng.choice([8192, 29200, 64240, 65535]))
            src_ip = str(rng.choice(NORMAL_IPS))
        else:
            vector = str(rng.choice(["SYN", "UDP", "HTTP"], p=[0.4, 0.35, 0.25]))
            if vector == "UDP":
                port = int(rng.choice([53, 123, 80]))
                proto = "UDP"
                duration = int(rng.integers(3_000, 180_000))
                fwd_pkts = int(rng.integers(90, 720))
                bwd_pkts = int(rng.integers(0, 2))
                pkt_mean = float(rng.uniform(520, 1380))
                syn_cnt = 0
                ack_cnt = 0
                init_win = 0
            elif vector == "HTTP":
                port = int(rng.choice([80, 443, 8080]))
                proto = "HTTP"
                duration = int(rng.integers(12_000, 260_000))
                fwd_pkts = int(rng.integers(75, 420))
                bwd_pkts = int(rng.integers(2, 14))
                pkt_mean = float(rng.uniform(240, 640))
                syn_cnt = int(rng.integers(1, 4))
                ack_cnt = int(rng.integers(4, 18))
                init_win = int(rng.choice([1024, 4096, 8192]))
            else:
                port = int(rng.choice([80, 443]))
                proto = "TCP"
                duration = int(rng.integers(3_000, 190_000))
                fwd_pkts = int(rng.integers(110, 780))
                bwd_pkts = int(rng.integers(0, 3))
                pkt_mean = float(rng.uniform(44, 110))
                syn_cnt = int(max(10, fwd_pkts * rng.uniform(0.75, 0.98)))
                ack_cnt = int(rng.integers(0, 2))
                init_win = int(rng.choice([512, 1024, 4096]))

            pkt_max = float(pkt_mean * rng.uniform(1.02, 1.3))
            fwd_len = fwd_pkts * pkt_mean
            bwd_len = bwd_pkts * float(rng.uniform(40, 220))
            dur_s = max(duration / 1_000_000.0, 0.0005)
            pps = (fwd_pkts + bwd_pkts) / dur_s
            bps = (fwd_len + bwd_len) / dur_s
            iat_mean = duration / max(fwd_pkts + bwd_pkts - 1, 1)
            iat_std = iat_mean * float(rng.uniform(0.03, 0.25))
            avg_pkt = (fwd_len + bwd_len) / max(fwd_pkts + bwd_pkts, 1)
            src_ip = str(rng.choice(BOTNET_IPS))

        rows.append({
            "Source IP": src_ip,
            "Destination IP": str(rng.choice(TARGET_SERVERS)),
            "Protocol": proto,
            "Timestamp": now_str,
            "Destination Port": port,
            "Flow Duration": duration,
            "Total Fwd Packets": fwd_pkts,
            "Total Backward Packets": bwd_pkts,
            "Total Length of Fwd Packets": round(fwd_len, 2),
            "Total Length of Bwd Packets": round(bwd_len, 2),
            "Fwd Packet Length Max": round(pkt_max, 2),
            "Fwd Packet Length Mean": round(pkt_mean, 2),
            "Flow Bytes/s": round(bps, 2),
            "Flow Packets/s": round(pps, 2),
            "Flow IAT Mean": round(iat_mean, 2),
            "Flow IAT Std": round(iat_std, 2),
            "SYN Flag Count": syn_cnt,
            "ACK Flag Count": ack_cnt,
            "Average Packet Size": round(avg_pkt, 2),
            "Init_Win_bytes_forward": init_win,
        })

    return pd.DataFrame(rows)
