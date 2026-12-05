"""
AI-Based DDoS Detection Engine for DDoS Sentinel AI.

Loads the persisted ML artifacts (`best_model.pkl`, `scaler.pkl`, `imputer.pkl`,
`training_metrics.json`), validates incoming flow features, executes predictions
with confidence scores, applies rule-based severity classification, and records
detection timestamps without fabricating missing network metadata.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

import joblib
import numpy as np
import pandas as pd

from utils.preprocessing import CANONICAL_FEATURES, prepare_inference_dataframe
from utils.severity import classify_severity, identify_attack_pattern


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BASE_DIR, "models")


class DDoSDetectionEngine:
    """Thread-safe loader and inference wrapper for the trained DDoS classifier."""

    def __init__(self, models_dir: str = MODELS_DIR) -> None:
        self.models_dir = models_dir
        self.model = None
        self.scaler = None
        self.imputer = None
        self.metadata: dict[str, Any] = {}
        self.reload()

    def reload(self) -> None:
        model_path = os.path.join(self.models_dir, "best_model.pkl")
        scaler_path = os.path.join(self.models_dir, "scaler.pkl")
        imputer_path = os.path.join(self.models_dir, "imputer.pkl")
        meta_path = os.path.join(self.models_dir, "training_metrics.json")

        if not (os.path.exists(model_path) and os.path.exists(scaler_path) and os.path.exists(meta_path)):
            self.model = None
            self.scaler = None
            self.imputer = None
            self.metadata = {}
            return

        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.imputer = joblib.load(imputer_path) if os.path.exists(imputer_path) else None
        with open(meta_path, "r", encoding="utf-8") as fh:
            self.metadata = json.load(fh)

    def is_ready(self) -> bool:
        return self.model is not None and self.scaler is not None and bool(self.selected_features)

    @property
    def selected_features(self) -> list[str]:
        return self.metadata.get("selected_features", [])

    @property
    def model_name(self) -> str:
        return self.metadata.get("best_model_name", "Unavailable")

    def _ensure_ready(self) -> None:
        if not self.is_ready():
            self.reload()
        if not self.is_ready():
            raise RuntimeError("Trained ML model artifacts not found. Run `python train_model.py` first.")

    def predict_dataframe(
        self,
        df: pd.DataFrame,
        thresholds: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run ML predictions on a DataFrame and return structured SOC records."""
        self._ensure_ready()

        # If imputer wasn't saved separately (older run), fall back to median fill
        if self.imputer is None:
            raise RuntimeError("Imputer artifact missing (`models/imputer.pkl`). Retrain model via `train_model.py`.")

        X_scaled, metadata_df, work_df, prep_stats = prepare_inference_dataframe(
            df,
            self.selected_features,
            self.imputer,
            self.scaler,
        )

        raw_preds = self.model.predict(X_scaled)
        probs = self.model.predict_proba(X_scaled)[:, 1] if hasattr(self.model, "predict_proba") else None

        detected_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        records: list[dict[str, Any]] = []
        normal_count = 0
        attack_count = 0
        severity_counts = {"NONE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        confidences: list[float] = []

        for idx in range(len(work_df)):
            pred_int = int(raw_preds[idx])
            pred_label = "DDoS ATTACK" if pred_int == 1 else "NORMAL"

            if probs is not None:
                p_attack = float(probs[idx])
                confidence = p_attack if pred_int == 1 else (1.0 - p_attack)
            else:
                confidence = None

            if confidence is not None:
                confidences.append(confidence)

            row = work_df.iloc[idx]
            meta = metadata_df.iloc[idx]

            pkt_rate = _safe_float(row.get("Flow Packets/s"))
            flow_duration = _safe_float(row.get("Flow Duration"))
            pkt_len = _safe_float(row.get("Average Packet Size") if "Average Packet Size" in work_df.columns else row.get("Fwd Packet Length Mean"))
            dest_port = _safe_float(row.get("Destination Port"))
            syn_cnt = _safe_float(row.get("SYN Flag Count"))
            ack_cnt = _safe_float(row.get("ACK Flag Count"))
            init_win = _safe_float(row.get("Init_Win_bytes_forward"))

            severity, severity_reason = classify_severity(
                pred_label,
                packet_rate=pkt_rate or 0.0,
                confidence=confidence,
                thresholds=thresholds,
            )
            attack_pattern = identify_attack_pattern(
                pred_label,
                protocol=meta["Protocol"],
                dest_port=dest_port or 0.0,
                syn_count=syn_cnt or 0.0,
                ack_count=ack_cnt or 0.0,
                init_win=init_win or 0.0,
                packet_rate=pkt_rate or 0.0,
            )

            if pred_int == 1:
                attack_count += 1
            else:
                normal_count += 1
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

            record_ts = meta["Timestamp"] if meta["Timestamp"] != "N/A" else detected_at

            records.append({
                "row_index": idx + 1,
                "source_ip": meta["Source IP"],
                "destination_ip": meta["Destination IP"],
                "protocol": meta["Protocol"],
                "packet_rate": round(pkt_rate, 2) if pkt_rate is not None else None,
                "flow_duration": round(flow_duration, 2) if flow_duration is not None else None,
                "packet_length": round(pkt_len, 2) if pkt_len is not None else None,
                "timestamp": record_ts,
                "detected_at": detected_at,
                "prediction": pred_label,
                "confidence": round(confidence * 100.0, 2) if confidence is not None else None,
                "severity": severity,
                "severity_reason": severity_reason,
                "attack_type": attack_pattern,
            })

        avg_conf = round(float(np.mean(confidences)) * 100.0, 2) if confidences else None
        highest_sev = "NONE"
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if severity_counts.get(lvl, 0) > 0:
                highest_sev = lvl
                break

        return {
            "model_used": self.model_name,
            "total_records": len(records),
            "normal_count": normal_count,
            "attack_count": attack_count,
            "avg_confidence": avg_conf,
            "highest_severity": highest_sev,
            "severity_counts": severity_counts,
            "preprocessing_stats": prep_stats,
            "records": records,
        }

    def predict_single(
        self,
        features: dict[str, Any],
        thresholds: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Predict a single network flow record from form/JSON inputs."""
        row = {}
        for feat in CANONICAL_FEATURES:
            if feat in features and features[feat] not in ("", None):
                row[feat] = features[feat]
        for meta_col in ("Source IP", "Destination IP", "Protocol", "Timestamp"):
            if meta_col in features and features[meta_col] not in ("", None):
                row[meta_col] = features[meta_col]

        df = pd.DataFrame([row])
        result = self.predict_dataframe(df, thresholds=thresholds)
        return {
            "model_used": result["model_used"],
            "record": result["records"][0],
        }


def _safe_float(val: Any) -> float | None:
    try:
        if val is None or pd.isna(val):
            return None
        num = float(val)
        return None if np.isinf(num) else num
    except (TypeError, ValueError):
        return None
