"""
Rule-Based Attack Severity Classification & Vector Identification.

Clearly separated from the Machine Learning model's binary classification
(NORMAL vs DDoS ATTACK). Severity levels (LOW, MEDIUM, HIGH, CRITICAL) are
derived from configurable traffic rate thresholds and prediction confidence.
"""

from __future__ import annotations

from typing import Any


DEFAULT_THRESHOLDS: dict[str, Any] = {
    "low_pps": 150.0,
    "medium_pps": 500.0,
    "high_pps": 1800.0,
    "critical_pps": 5000.0,
    "confidence_threshold": 0.50,
}

SEVERITY_DESCRIPTIONS: dict[str, str] = {
    "NONE": "Safe baseline traffic within normal operating parameters.",
    "LOW": "Minor suspicious activity; monitor source flow for escalation.",
    "MEDIUM": "Unusual traffic pattern exceeding baseline packet-rate thresholds.",
    "HIGH": "Strong indicators of malicious flooding or resource exhaustion.",
    "CRITICAL": "Severe traffic overload indicators; immediate mitigation advised.",
}


def classify_severity(
    prediction: str,
    packet_rate: float,
    confidence: float | None = None,
    thresholds: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """
    Classify severity separately from the ML model's binary label.

    Returns (severity_level, rationale_string).
    """
    if prediction != "DDoS ATTACK":
        return "NONE", SEVERITY_DESCRIPTIONS["NONE"]

    cfg = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    pps = float(packet_rate or 0.0)
    conf = float(confidence) if confidence is not None else 0.75

    critical_pps = float(cfg["critical_pps"])
    high_pps = float(cfg["high_pps"])
    medium_pps = float(cfg["medium_pps"])

    if pps >= critical_pps or (pps >= high_pps and conf >= 0.92):
        return "CRITICAL", SEVERITY_DESCRIPTIONS["CRITICAL"]
    if pps >= high_pps or (pps >= medium_pps and conf >= 0.85):
        return "HIGH", SEVERITY_DESCRIPTIONS["HIGH"]
    if pps >= medium_pps or conf >= 0.72:
        return "MEDIUM", SEVERITY_DESCRIPTIONS["MEDIUM"]
    return "LOW", SEVERITY_DESCRIPTIONS["LOW"]


def identify_attack_pattern(
    prediction: str,
    protocol: str = "N/A",
    dest_port: float = 0.0,
    syn_count: float = 0.0,
    ack_count: float = 0.0,
    init_win: float = 0.0,
    packet_rate: float = 0.0,
) -> str:
    """Identify suspicious traffic vector from observable flow attributes."""
    if prediction != "DDoS ATTACK":
        return "Normal Traffic"

    proto = str(protocol or "N/A").upper()
    if syn_count >= 8 and ack_count <= 4:
        return "SYN Flood"
    if proto == "UDP" or (int(dest_port or 0) in {53, 123, 1900} and init_win == 0):
        return "UDP Flood"
    if proto in {"HTTP", "HTTPS"} or (int(dest_port or 0) in {80, 443, 8080} and ack_count >= 3):
        return "HTTP Flood"
    if packet_rate >= 3000:
        return "Volumetric Flood"
    return "DDoS Anomaly"
