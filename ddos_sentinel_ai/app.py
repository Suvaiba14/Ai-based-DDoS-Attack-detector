"""
DDoS Sentinel AI - Flask Web Application & REST API Backend.

AI-Powered DDoS Attack Detection and Simulated Prevention System.
"""

from __future__ import annotations

import io
import json
import os
import sys
import threading
from datetime import datetime
from typing import Any

import pandas as pd
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from database.database import (
    block_ip_simulated,
    clear_attack_history,
    get_attack_history,
    get_blocked_ips,
    get_dashboard_stats,
    get_detection_batches,
    get_settings,
    get_suspicious_ips,
    init_db,
    record_traffic_batch,
    reset_all_telemetry,
    unblock_ip_simulated,
    update_settings,
)
from train_model import DEFAULT_DATASET_PATH, MODELS_DIR, train_and_evaluate
from utils.detection import DDoSDetectionEngine
from utils.preprocessing import CANONICAL_FEATURES
from utils.report_generator import build_attack_history_csv, build_executive_summary_csv
from utils.traffic_generator import generate_simulated_traffic_batch

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB CSV upload limit
UPLOAD_DIR = os.path.join(BASE_DIR, "dataset", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Initialize SQLite database automatically on startup
init_db()

# Initialize AI Detection Engine
engine = DDoSDetectionEngine()

# Thread-safe simulation & latest batch cache
_sim_lock = threading.Lock()
_simulation_state: dict[str, Any] = {
    "active": False,
    "started_at": None,
    "session_packets": 0,
    "session_normal": 0,
    "session_attacks": 0,
}
_latest_csv_results: list[dict[str, Any]] = []


def _load_training_metrics() -> dict[str, Any]:
    metrics_path = os.path.join(MODELS_DIR, "training_metrics.json")
    if not os.path.exists(metrics_path):
        return {}
    with open(metrics_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


@app.context_processor
def inject_globals() -> dict[str, Any]:
    stats = get_dashboard_stats()
    return {
        "app_title": "DDOS SENTINEL AI",
        "app_subtitle": "AI-POWERED NETWORK THREAT DETECTION AND PREVENTION",
        "global_status": stats["security_status"],
        "active_model_name": engine.model_name if engine.is_ready() else "Not Trained",
    }


# ---------------------------------------------------------------------------
# PAGE ROUTES
# ---------------------------------------------------------------------------

@app.route("/")
@app.route("/dashboard")
def dashboard_page() -> str:
    stats = get_dashboard_stats()
    metrics = _load_training_metrics()
    return render_template("dashboard.html", active_page="dashboard", stats=stats, metrics=metrics)


@app.route("/index")
def index_page() -> str:
    stats = get_dashboard_stats()
    metrics = _load_training_metrics()
    return render_template("index.html", active_page="dashboard", stats=stats, metrics=metrics)


@app.route("/monitoring")
def monitoring_page() -> str:
    settings = get_settings()
    return render_template(
        "monitoring.html",
        active_page="monitoring",
        settings=settings,
        sim_state=_simulation_state,
    )


@app.route("/detection")
def detection_page() -> str:
    return render_template(
        "detection.html",
        active_page="detection",
        canonical_features=CANONICAL_FEATURES,
        selected_features=engine.selected_features,
        model_name=engine.model_name,
    )


@app.route("/performance")
def performance_page() -> str:
    metrics = _load_training_metrics()
    return render_template("performance.html", active_page="performance", metrics=metrics)


@app.route("/history")
def history_page() -> str:
    history = get_attack_history()
    return render_template("history.html", active_page="history", history=history)


@app.route("/prevention")
def prevention_page() -> str:
    suspicious = get_suspicious_ips()
    blocked = get_blocked_ips()
    return render_template(
        "prevention.html",
        active_page="prevention",
        suspicious_ips=suspicious,
        blocked_history=blocked,
    )


@app.route("/reports")
def reports_page() -> str:
    stats = get_dashboard_stats()
    metrics = _load_training_metrics()
    batches = get_detection_batches()
    history = get_attack_history(limit=100)
    return render_template(
        "reports.html",
        active_page="reports",
        stats=stats,
        metrics=metrics,
        batches=batches,
        history=history,
    )


@app.route("/settings")
def settings_page() -> str:
    settings = get_settings()
    metrics = _load_training_metrics()
    return render_template("settings.html", active_page="settings", settings=settings, metrics=metrics)


# ---------------------------------------------------------------------------
# DASHBOARD & TELEMETRY APIS
# ---------------------------------------------------------------------------

@app.route("/api/dashboard/stats", methods=["GET"])
def api_dashboard_stats():
    stats = get_dashboard_stats()
    metrics = _load_training_metrics()
    return jsonify({
        "status": "ok",
        "stats": stats,
        "model_info": {
            "ready": engine.is_ready(),
            "best_model_name": engine.model_name,
            "best_metrics": metrics.get("best_model_metrics", {}),
            "is_synthetic_demo": metrics.get("is_synthetic_demo", True),
            "dataset_file": metrics.get("dataset_file", "sample_dataset.csv"),
        },
        "simulation_active": _simulation_state["active"],
    })


# ---------------------------------------------------------------------------
# LIVE TRAFFIC MONITORING APIS (SIMULATION MODE)
# ---------------------------------------------------------------------------

@app.route("/api/monitoring/start", methods=["POST"])
def api_monitoring_start():
    with _sim_lock:
        _simulation_state["active"] = True
        _simulation_state["started_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        _simulation_state["session_packets"] = 0
        _simulation_state["session_normal"] = 0
        _simulation_state["session_attacks"] = 0
    settings = get_settings()
    return jsonify({
        "status": "ok",
        "message": "SIMULATION MODE started.",
        "simulation_state": _simulation_state,
        "interval_ms": settings["simulation_interval_ms"],
    })


@app.route("/api/monitoring/stop", methods=["POST"])
def api_monitoring_stop():
    with _sim_lock:
        _simulation_state["active"] = False
    return jsonify({
        "status": "ok",
        "message": "SIMULATION MODE stopped.",
        "simulation_state": _simulation_state,
    })


@app.route("/api/monitoring/tick", methods=["GET"])
def api_monitoring_tick():
    if not engine.is_ready():
        return jsonify({"status": "error", "error": "ML model is not trained yet."}), 503

    force = request.args.get("force", "0") == "1"
    if not _simulation_state["active"] and not force:
        return jsonify({
            "status": "stopped",
            "simulation_state": _simulation_state,
        })

    settings = get_settings()
    sim_df = generate_simulated_traffic_batch(batch_size=6, attack_probability=0.35)
    result = engine.predict_dataframe(sim_df, thresholds=settings)

    db_res = record_traffic_batch(
        records=result["records"],
        source_mode="SIMULATION MODE",
        model_used=result["model_used"],
        filename=None,
        avg_confidence=result["avg_confidence"],
        highest_severity=result["highest_severity"],
    )

    with _sim_lock:
        _simulation_state["session_packets"] += result["total_records"]
        _simulation_state["session_normal"] += result["normal_count"]
        _simulation_state["session_attacks"] += result["attack_count"]

    rates = [r["packet_rate"] or 0.0 for r in result["records"]]
    total_pps = round(sum(rates), 2)
    avg_pps = round(total_pps / max(len(rates), 1), 2)
    total_bytes_kb = round(
        sum((r["packet_rate"] or 0.0) * (r["packet_length"] or 120.0) for r in result["records"]) / 1024.0,
        2,
    )

    return jsonify({
        "status": "ok",
        "mode": "SIMULATION MODE",
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "batch_total": result["total_records"],
        "batch_normal": result["normal_count"],
        "batch_attacks": result["attack_count"],
        "total_pps": total_pps,
        "avg_pps": avg_pps,
        "volume_kbps": total_bytes_kb,
        "auto_blocked": db_res["auto_blocked"],
        "records": result["records"],
        "simulation_state": dict(_simulation_state),
    })


# ---------------------------------------------------------------------------
# AI ATTACK DETECTION APIS (CSV UPLOAD & MANUAL INSPECTION)
# ---------------------------------------------------------------------------

@app.route("/api/detect/csv", methods=["POST"])
def api_detect_csv():
    global _latest_csv_results
    if not engine.is_ready():
        return jsonify({"status": "error", "error": "Trained ML model not found. Train model first."}), 503

    use_sample = request.form.get("use_sample", "false").lower() == "true"
    max_rows_raw = request.form.get("max_rows", "500")
    try:
        max_rows = max(1, min(int(max_rows_raw), 5000))
    except ValueError:
        max_rows = 500

    try:
        if use_sample:
            if not os.path.exists(DEFAULT_DATASET_PATH):
                return jsonify({"status": "error", "error": "Sample dataset not found."}), 404
            df = pd.read_csv(DEFAULT_DATASET_PATH).head(max_rows)
            filename = "sample_dataset.csv (Demo Slice)"
        else:
            if "file" not in request.files:
                return jsonify({"status": "error", "error": "No CSV file uploaded."}), 400
            file = request.files["file"]
            if not file or not file.filename:
                return jsonify({"status": "error", "error": "Please select a valid CSV file."}), 400
            filename = secure_filename(file.filename)
            if not filename.lower().endswith(".csv"):
                return jsonify({"status": "error", "error": "Only .csv files are supported."}), 400
            raw_bytes = file.read()
            if not raw_bytes:
                return jsonify({"status": "error", "error": "Uploaded CSV file is empty."}), 400
            df = pd.read_csv(io.BytesIO(raw_bytes))
            if len(df) > max_rows:
                df = df.head(max_rows)

        # Build clean preview of first 8 rows before prediction
        preview_cols = list(df.columns)[:12]
        preview_rows = df[preview_cols].head(8).fillna("NaN").astype(str).to_dict(orient="records")

        settings = get_settings()
        result = engine.predict_dataframe(df, thresholds=settings)

        record_traffic_batch(
            records=result["records"],
            source_mode="CSV_UPLOAD",
            model_used=result["model_used"],
            filename=filename,
            avg_confidence=result["avg_confidence"],
            highest_severity=result["highest_severity"],
        )
        _latest_csv_results = result["records"]

        return jsonify({
            "status": "ok",
            "filename": filename,
            "preview_columns": preview_cols,
            "preview_rows": preview_rows,
            "result": result,
        })
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400
    except pd.errors.ParserError:
        return jsonify({"status": "error", "error": "Malformed CSV file. Unable to parse columns."}), 400
    except Exception as exc:
        return jsonify({"status": "error", "error": f"Analysis failed: {exc}"}), 500


@app.route("/api/detect/manual", methods=["POST"])
def api_detect_manual():
    if not engine.is_ready():
        return jsonify({"status": "error", "error": "Trained ML model not found."}), 503
    payload = request.get_json(silent=True) or {}
    try:
        settings = get_settings()
        res = engine.predict_single(payload, thresholds=settings)
        record_traffic_batch(
            records=[res["record"]],
            source_mode="MANUAL_CHECK",
            model_used=res["model_used"],
            filename="Single Flow Inspection",
            avg_confidence=res["record"]["confidence"],
            highest_severity=res["record"]["severity"],
        )
        return jsonify({"status": "ok", **res})
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"status": "error", "error": str(exc)}), 500


@app.route("/api/detect/download-latest", methods=["GET"])
def api_detect_download_latest():
    if not _latest_csv_results:
        return jsonify({"status": "error", "error": "No recent CSV detection results available to download."}), 404
    df = pd.DataFrame(_latest_csv_results)
    csv_text = df.to_csv(index=False)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ddos_detection_results.csv"},
    )


@app.route("/api/detect/sample-csv", methods=["GET"])
def api_detect_sample_csv():
    if not os.path.exists(DEFAULT_DATASET_PATH):
        return jsonify({"status": "error", "error": "Sample dataset missing."}), 404
    with open(DEFAULT_DATASET_PATH, "r", encoding="utf-8") as fh:
        content = fh.read()
    return Response(
        content,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sample_dataset.csv"},
    )


# ---------------------------------------------------------------------------
# MODEL PERFORMANCE & RETRAINING APIS
# ---------------------------------------------------------------------------

@app.route("/api/performance/metrics", methods=["GET"])
def api_performance_metrics():
    metrics = _load_training_metrics()
    if not metrics:
        return jsonify({"status": "error", "error": "Training metrics not found. Run train_model.py."}), 404
    return jsonify({"status": "ok", "metrics": metrics})


@app.route("/api/performance/retrain", methods=["POST"])
def api_performance_retrain():
    try:
        dataset_path = DEFAULT_DATASET_PATH
        if "file" in request.files and request.files["file"].filename:
            f = request.files["file"]
            fname = secure_filename(f.filename)
            if not fname.lower().endswith(".csv"):
                return jsonify({"status": "error", "error": "Training dataset must be a .csv file."}), 400
            save_path = os.path.join(UPLOAD_DIR, fname)
            f.save(save_path)
            dataset_path = save_path

        metrics = train_and_evaluate(dataset_path=dataset_path)
        engine.reload()
        return jsonify({"status": "ok", "metrics": metrics})
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"status": "error", "error": f"Retraining failed: {exc}"}), 500


# ---------------------------------------------------------------------------
# ATTACK HISTORY APIS
# ---------------------------------------------------------------------------

@app.route("/api/history", methods=["GET"])
def api_history():
    rows = get_attack_history(
        search=request.args.get("search", ""),
        severity=request.args.get("severity", ""),
        attack_type=request.args.get("attack_type", ""),
        date_from=request.args.get("date_from", ""),
        date_to=request.args.get("date_to", ""),
    )
    return jsonify({"status": "ok", "count": len(rows), "history": rows})


@app.route("/api/history/clear", methods=["POST"])
def api_history_clear():
    deleted = clear_attack_history()
    return jsonify({"status": "ok", "deleted": deleted})


# ---------------------------------------------------------------------------
# SIMULATED PREVENTION CENTER APIS
# ---------------------------------------------------------------------------

@app.route("/api/prevention/status", methods=["GET"])
def api_prevention_status():
    suspicious = get_suspicious_ips()
    blocked_history = get_blocked_ips()
    active_blocked = [b for b in blocked_history if b["status"] == "BLOCKED"]
    return jsonify({
        "status": "ok",
        "mode": "SIMULATED PREVENTION",
        "suspicious_ips": suspicious,
        "blocked_history": blocked_history,
        "active_blocked_count": len({b["ip_address"] for b in active_blocked}),
        "total_actions": len(blocked_history),
    })


@app.route("/api/prevention/block", methods=["POST"])
def api_prevention_block():
    payload = request.get_json(silent=True) or {}
    ip_addr = payload.get("ip_address", "")
    reason = payload.get("reason", "Manual SOC Simulated Mitigation")
    severity = payload.get("severity", "HIGH")
    packet_rate = payload.get("packet_rate")
    try:
        res = block_ip_simulated(ip_addr, reason=reason, severity=severity, packet_rate=packet_rate)
        return jsonify({"status": "ok", "result": res})
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400


@app.route("/api/prevention/unblock", methods=["POST"])
def api_prevention_unblock():
    payload = request.get_json(silent=True) or {}
    ip_addr = payload.get("ip_address", "")
    try:
        res = unblock_ip_simulated(ip_addr)
        return jsonify({"status": "ok", "result": res})
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400


# ---------------------------------------------------------------------------
# REPORTS & SETTINGS APIS
# ---------------------------------------------------------------------------

@app.route("/api/reports/summary", methods=["GET"])
def api_reports_summary():
    return jsonify({
        "status": "ok",
        "stats": get_dashboard_stats(),
        "metrics": _load_training_metrics(),
        "batches": get_detection_batches(),
        "history_count": len(get_attack_history(limit=1000)),
    })


@app.route("/api/reports/download/attacks", methods=["GET"])
def api_download_attacks_report():
    rows = get_attack_history(limit=2000)
    csv_text = build_attack_history_csv(rows)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ddos_attack_history_report.csv"},
    )


@app.route("/api/reports/download/executive", methods=["GET"])
def api_download_executive_report():
    stats = get_dashboard_stats()
    metrics = _load_training_metrics()
    rows = get_attack_history(limit=2000)
    csv_text = build_executive_summary_csv(stats, metrics, rows)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ddos_sentinel_executive_report.csv"},
    )


@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    if request.method == "GET":
        return jsonify({"status": "ok", "settings": get_settings()})
    payload = request.get_json(silent=True) or {}
    try:
        updated = update_settings(payload)
        return jsonify({"status": "ok", "settings": updated})
    except Exception as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400


@app.route("/api/settings/reset-telemetry", methods=["POST"])
def api_settings_reset():
    reset_all_telemetry()
    return jsonify({"status": "ok", "message": "All SQLite telemetry, attack history, and blocklists cleared."})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
