"""
Report Generation Utilities for DDoS Sentinel AI.

Produces downloadable CSV reports containing actual SQLite attack history,
traffic statistics, and evaluated ML model performance summaries.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Any


def build_attack_history_csv(history_rows: list[dict[str, Any]]) -> str:
    """Serialize SQLite attack history rows into CSV text."""
    output = io.StringIO()
    fieldnames = [
        "detection_code",
        "source_ip",
        "destination_ip",
        "protocol",
        "packet_rate",
        "flow_duration",
        "packet_length",
        "attack_type",
        "confidence",
        "severity",
        "status",
        "source_mode",
        "timestamp",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in history_rows:
        writer.writerow({k: row.get(k, "") for k in fieldnames})
    return output.getvalue()


def build_executive_summary_csv(
    stats: dict[str, Any],
    metrics: dict[str, Any],
    history_rows: list[dict[str, Any]],
) -> str:
    """Generate a combined executive SOC report CSV with real stats, ML metrics, and incidents."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["DDOS SENTINEL AI - EXECUTIVE SECURITY REPORT"])
    writer.writerow(["Generated At", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
    writer.writerow([])

    writer.writerow(["SYSTEM TELEMETRY SUMMARY"])
    writer.writerow(["Total Packets Analyzed", stats.get("total_packets", 0)])
    writer.writerow(["Normal Traffic Count", stats.get("normal_count", 0)])
    writer.writerow(["DDoS Attacks Detected", stats.get("attack_count", 0)])
    writer.writerow(["Suspicious Source IPs", stats.get("suspicious_ips", 0)])
    writer.writerow(["Simulated Blocked IPs", stats.get("blocked_ips", 0)])
    writer.writerow(["Current Security Status", stats.get("security_status", "SECURE")])
    writer.writerow([])

    writer.writerow(["MACHINE LEARNING EVALUATION SUMMARY"])
    writer.writerow(["Dataset", metrics.get("dataset_file", "N/A")])
    writer.writerow(["Best Model Selected", metrics.get("best_model_name", "N/A")])
    writer.writerow(["Model", "Accuracy (%)", "Precision (%)", "Recall (%)", "F1-Score (%)"])
    for m in metrics.get("models", []):
        writer.writerow([
            m["name"],
            round(m["accuracy"] * 100, 2),
            round(m["precision"] * 100, 2),
            round(m["recall"] * 100, 2),
            round(m["f1_score"] * 100, 2),
        ])
    writer.writerow([])

    writer.writerow(["DETECTED ATTACK INCIDENTS"])
    writer.writerow([
        "Detection ID", "Source IP", "Destination IP", "Protocol",
        "Packet Rate (pps)", "Attack Type", "Confidence (%)", "Severity", "Status", "Timestamp"
    ])
    for row in history_rows:
        writer.writerow([
            row.get("detection_code", ""),
            row.get("source_ip", ""),
            row.get("destination_ip", ""),
            row.get("protocol", ""),
            row.get("packet_rate", ""),
            row.get("attack_type", ""),
            row.get("confidence", ""),
            row.get("severity", ""),
            row.get("status", ""),
            row.get("timestamp", ""),
        ])
    return output.getvalue()
