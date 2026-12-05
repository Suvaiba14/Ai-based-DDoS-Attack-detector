"""
SQLite Database Layer for DDoS Sentinel AI.

Manages persistent storage for:
- traffic_records: All analyzed/simulated traffic flows
- detection_results: Summary logs of CSV upload / batch analyses
- attack_history: Detected DDoS attack events with severity and status
- blocked_ips: Application-level SIMULATED IP blocking records (never modifies OS firewall)
- settings: Configurable severity thresholds and simulation controls
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Iterator

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "sentinel.db")


@contextmanager
def get_connection(db_path: str = DB_PATH) -> Iterator[sqlite3.Connection]:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: str = DB_PATH) -> None:
    """Create all required tables and seed default configuration if empty."""
    with get_connection(db_path) as conn:
        cur = conn.cursor()

        cur.execute("""
            CREATE TABLE IF NOT EXISTS traffic_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                destination_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                packet_rate REAL,
                flow_duration REAL,
                packet_length REAL,
                prediction TEXT NOT NULL,
                confidence REAL,
                severity TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                source_mode TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS detection_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                model_used TEXT NOT NULL,
                total_records INTEGER NOT NULL,
                normal_count INTEGER NOT NULL,
                attack_count INTEGER NOT NULL,
                avg_confidence REAL,
                highest_severity TEXT NOT NULL,
                source_mode TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS attack_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detection_code TEXT UNIQUE NOT NULL,
                source_ip TEXT NOT NULL,
                destination_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                packet_rate REAL,
                flow_duration REAL,
                packet_length REAL,
                attack_type TEXT NOT NULL,
                confidence REAL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                source_mode TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                reason TEXT NOT NULL,
                severity TEXT NOT NULL,
                packet_rate REAL,
                status TEXT NOT NULL DEFAULT 'BLOCKED',
                blocked_at TEXT NOT NULL,
                unblocked_at TEXT,
                action_note TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        defaults = {
            "low_pps": "150",
            "medium_pps": "500",
            "high_pps": "1800",
            "critical_pps": "5000",
            "confidence_threshold": "0.50",
            "auto_block_simulation": "false",
            "simulation_interval_ms": "1500",
        }
        for k, v in defaults.items():
            cur.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (k, v),
            )


def get_settings(db_path: str = DB_PATH) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    raw = {row["key"]: row["value"] for row in rows}
    return {
        "low_pps": float(raw.get("low_pps", 150)),
        "medium_pps": float(raw.get("medium_pps", 500)),
        "high_pps": float(raw.get("high_pps", 1800)),
        "critical_pps": float(raw.get("critical_pps", 5000)),
        "confidence_threshold": float(raw.get("confidence_threshold", 0.50)),
        "auto_block_simulation": raw.get("auto_block_simulation", "false").lower() == "true",
        "simulation_interval_ms": int(float(raw.get("simulation_interval_ms", 1500))),
    }


def update_settings(payload: dict[str, Any], db_path: str = DB_PATH) -> dict[str, Any]:
    allowed = {
        "low_pps",
        "medium_pps",
        "high_pps",
        "critical_pps",
        "confidence_threshold",
        "auto_block_simulation",
        "simulation_interval_ms",
    }
    with get_connection(db_path) as conn:
        for key, val in payload.items():
            if key in allowed:
                if isinstance(val, bool):
                    val_str = "true" if val else "false"
                else:
                    val_str = str(val)
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, val_str),
                )
    return get_settings(db_path)


def record_traffic_batch(
    records: list[dict[str, Any]],
    source_mode: str,
    model_used: str,
    filename: str | None = None,
    avg_confidence: float | None = None,
    highest_severity: str = "NONE",
    db_path: str = DB_PATH,
) -> dict[str, Any]:
    """Persist analyzed traffic records, batch summary, and detected attack alerts."""
    if not records:
        return {"recorded": 0, "attacks_logged": 0, "auto_blocked": []}

    settings = get_settings(db_path)
    auto_block = settings["auto_block_simulation"]
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    auto_blocked: list[str] = []

    normal_count = sum(1 for r in records if r["prediction"] == "NORMAL")
    attack_count = len(records) - normal_count

    with get_connection(db_path) as conn:
        # Check currently blocked IPs (simulated)
        blocked_rows = conn.execute(
            "SELECT DISTINCT ip_address FROM blocked_ips WHERE status = 'BLOCKED'"
        ).fetchall()
        active_blocked = {row["ip_address"] for row in blocked_rows}

        traffic_params = []
        attack_params = []

        for r in records:
            ts = r.get("timestamp") or now_str
            src_ip = r.get("source_ip") or "N/A"
            dst_ip = r.get("destination_ip") or "N/A"
            proto = r.get("protocol") or "N/A"

            traffic_params.append((
                src_ip,
                dst_ip,
                proto,
                r.get("packet_rate"),
                r.get("flow_duration"),
                r.get("packet_length"),
                r["prediction"],
                r.get("confidence"),
                r["severity"],
                r["attack_type"],
                source_mode,
                ts,
            ))

            if r["prediction"] == "DDoS ATTACK":
                code = f"DET-{datetime.now().strftime('%m%d%H%M%S')}-{uuid.uuid4().hex[:5].upper()}"
                status = "ACTIVE"
                if src_ip != "N/A" and src_ip in active_blocked:
                    status = "MITIGATED"
                elif (
                    auto_block
                    and src_ip != "N/A"
                    and r["severity"] in {"HIGH", "CRITICAL"}
                ):
                    status = "MITIGATED"
                    active_blocked.add(src_ip)
                    auto_blocked.append(src_ip)
                    conn.execute(
                        """
                        INSERT INTO blocked_ips (ip_address, reason, severity, packet_rate, status, blocked_at, action_note)
                        VALUES (?, ?, ?, ?, 'BLOCKED', ?, ?)
                        """,
                        (
                            src_ip,
                            f"Auto-mitigated {r['attack_type']} ({r['severity']})",
                            r["severity"],
                            r.get("packet_rate"),
                            now_str,
                            "SIMULATED BLOCK (Auto-Prevention Policy)",
                        ),
                    )

                attack_params.append((
                    code,
                    src_ip,
                    dst_ip,
                    proto,
                    r.get("packet_rate"),
                    r.get("flow_duration"),
                    r.get("packet_length"),
                    r["attack_type"],
                    r.get("confidence"),
                    r["severity"],
                    status,
                    source_mode,
                    ts,
                ))

        conn.executemany(
            """
            INSERT INTO traffic_records (
                source_ip, destination_ip, protocol, packet_rate, flow_duration,
                packet_length, prediction, confidence, severity, attack_type, source_mode, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            traffic_params,
        )

        if attack_params:
            conn.executemany(
                """
                INSERT INTO attack_history (
                    detection_code, source_ip, destination_ip, protocol, packet_rate,
                    flow_duration, packet_length, attack_type, confidence, severity,
                    status, source_mode, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                attack_params,
            )

        if filename:
            conn.execute(
                """
                INSERT INTO detection_results (
                    filename, model_used, total_records, normal_count, attack_count,
                    avg_confidence, highest_severity, source_mode, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    filename,
                    model_used,
                    len(records),
                    normal_count,
                    attack_count,
                    avg_confidence,
                    highest_severity,
                    source_mode,
                    now_str,
                ),
            )

    return {
        "recorded": len(records),
        "attacks_logged": len(attack_params),
        "auto_blocked": auto_blocked,
    }


def get_dashboard_stats(db_path: str = DB_PATH) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_packets,
                COALESCE(SUM(CASE WHEN prediction = 'NORMAL' THEN 1 ELSE 0 END), 0) AS normal_count,
                COALESCE(SUM(CASE WHEN prediction = 'DDoS ATTACK' THEN 1 ELSE 0 END), 0) AS attack_count
            FROM traffic_records
            """
        ).fetchone()

        suspicious_ips = conn.execute(
            """
            SELECT COUNT(DISTINCT source_ip) AS cnt
            FROM attack_history
            WHERE source_ip != 'N/A'
            """
        ).fetchone()["cnt"]

        active_attacks = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM attack_history
            WHERE status = 'ACTIVE'
            """
        ).fetchone()["cnt"]

        blocked_count = conn.execute(
            """
            SELECT COUNT(DISTINCT ip_address) AS cnt
            FROM blocked_ips
            WHERE status = 'BLOCKED'
            """
        ).fetchone()["cnt"]

        sev_rows = conn.execute(
            """
            SELECT severity, COUNT(*) AS cnt
            FROM attack_history
            GROUP BY severity
            """
        ).fetchall()
        severity_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for row in sev_rows:
            if row["severity"] in severity_dist:
                severity_dist[row["severity"]] = row["cnt"]

        recent_alerts = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, detection_code, source_ip, destination_ip, protocol,
                       packet_rate, attack_type, confidence, severity, status, source_mode, timestamp
                FROM attack_history
                ORDER BY id DESC
                LIMIT 8
                """
            ).fetchall()
        ]

        # Build timeline from last 40 traffic batches/records
        timeline_rows = conn.execute(
            """
            SELECT timestamp,
                   SUM(CASE WHEN prediction = 'NORMAL' THEN 1 ELSE 0 END) AS normal_cnt,
                   SUM(CASE WHEN prediction = 'DDoS ATTACK' THEN 1 ELSE 0 END) AS attack_cnt,
                   AVG(COALESCE(packet_rate, 0)) AS avg_pps
            FROM (
                SELECT timestamp, prediction, packet_rate
                FROM traffic_records
                ORDER BY id DESC
                LIMIT 300
            )
            GROUP BY timestamp
            ORDER BY timestamp ASC
            LIMIT 25
            """
        ).fetchall()
        timeline = [dict(r) for r in timeline_rows]

        recent_batches = [
            dict(r)
            for r in conn.execute(
                """
                SELECT * FROM detection_results
                ORDER BY id DESC
                LIMIT 5
                """
            ).fetchall()
        ]

    # Security status based on active unmitigated attacks
    if active_attacks >= 5 or severity_dist["CRITICAL"] > 0 and active_attacks > 0:
        security_status = "UNDER ATTACK"
    elif active_attacks > 0:
        security_status = "ELEVATED RISK"
    else:
        security_status = "SECURE"

    return {
        "total_packets": totals["total_packets"],
        "normal_count": totals["normal_count"],
        "attack_count": totals["attack_count"],
        "suspicious_ips": suspicious_ips,
        "blocked_ips": blocked_count,
        "active_attacks": active_attacks,
        "security_status": security_status,
        "severity_distribution": severity_dist,
        "recent_alerts": recent_alerts,
        "timeline": timeline,
        "recent_batches": recent_batches,
    }


def get_attack_history(
    search: str = "",
    severity: str = "",
    attack_type: str = "",
    date_from: str = "",
    date_to: str = "",
    limit: int = 300,
    db_path: str = DB_PATH,
) -> list[dict[str, Any]]:
    query = "SELECT * FROM attack_history WHERE 1=1"
    params: list[Any] = []

    if search:
        like = f"%{search.strip()}%"
        query += " AND (detection_code LIKE ? OR source_ip LIKE ? OR protocol LIKE ? OR attack_type LIKE ?)"
        params.extend([like, like, like, like])
    if severity:
        query += " AND severity = ?"
        params.append(severity.strip().upper())
    if attack_type:
        query += " AND attack_type = ?"
        params.append(attack_type.strip())
    if date_from:
        query += " AND substr(timestamp, 1, 10) >= ?"
        params.append(date_from.strip())
    if date_to:
        query += " AND substr(timestamp, 1, 10) <= ?"
        params.append(date_to.strip())

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def clear_attack_history(db_path: str = DB_PATH) -> int:
    with get_connection(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM attack_history").fetchone()[0]
        conn.execute("DELETE FROM attack_history")
    return int(count)


def reset_all_telemetry(db_path: str = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM traffic_records")
        conn.execute("DELETE FROM detection_results")
        conn.execute("DELETE FROM attack_history")
        conn.execute("DELETE FROM blocked_ips")


def get_suspicious_ips(db_path: str = DB_PATH) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                a.source_ip,
                COUNT(*) AS attack_events,
                MAX(COALESCE(a.packet_rate, 0)) AS max_packet_rate,
                MAX(a.timestamp) AS last_seen,
                GROUP_CONCAT(DISTINCT a.attack_type) AS attack_types,
                CASE
                    WHEN MAX(CASE WHEN a.severity = 'CRITICAL' THEN 4
                                  WHEN a.severity = 'HIGH' THEN 3
                                  WHEN a.severity = 'MEDIUM' THEN 2
                                  ELSE 1 END) = 4 THEN 'CRITICAL'
                    WHEN MAX(CASE WHEN a.severity = 'CRITICAL' THEN 4
                                  WHEN a.severity = 'HIGH' THEN 3
                                  WHEN a.severity = 'MEDIUM' THEN 2
                                  ELSE 1 END) = 3 THEN 'HIGH'
                    WHEN MAX(CASE WHEN a.severity = 'CRITICAL' THEN 4
                                  WHEN a.severity = 'HIGH' THEN 3
                                  WHEN a.severity = 'MEDIUM' THEN 2
                                  ELSE 1 END) = 2 THEN 'MEDIUM'
                    ELSE 'LOW'
                END AS highest_severity,
                EXISTS (
                    SELECT 1 FROM blocked_ips b
                    WHERE b.ip_address = a.source_ip AND b.status = 'BLOCKED'
                ) AS is_blocked
            FROM attack_history a
            WHERE a.source_ip != 'N/A'
            GROUP BY a.source_ip
            ORDER BY attack_events DESC, max_packet_rate DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def block_ip_simulated(
    ip_address: str,
    reason: str = "Manual SOC Simulation Block",
    severity: str = "HIGH",
    packet_rate: float | None = None,
    db_path: str = DB_PATH,
) -> dict[str, Any]:
    ip_clean = ip_address.strip()
    if not ip_clean or ip_clean == "N/A":
        raise ValueError("A valid IP address is required for simulated blocking.")

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM blocked_ips WHERE ip_address = ? AND status = 'BLOCKED'",
            (ip_clean,),
        ).fetchone()
        if existing:
            return {"ip_address": ip_clean, "status": "ALREADY_BLOCKED"}

        conn.execute(
            """
            INSERT INTO blocked_ips (ip_address, reason, severity, packet_rate, status, blocked_at, action_note)
            VALUES (?, ?, ?, ?, 'BLOCKED', ?, ?)
            """,
            (
                ip_clean,
                reason,
                severity,
                packet_rate,
                now_str,
                "SIMULATED APPLICATION BLOCK (OS Firewall Untouched)",
            ),
        )
        conn.execute(
            "UPDATE attack_history SET status = 'MITIGATED' WHERE source_ip = ? AND status = 'ACTIVE'",
            (ip_clean,),
        )
    return {"ip_address": ip_clean, "status": "BLOCKED", "blocked_at": now_str}


def unblock_ip_simulated(ip_address: str, db_path: str = DB_PATH) -> dict[str, Any]:
    ip_clean = ip_address.strip()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE blocked_ips
            SET status = 'UNBLOCKED', unblocked_at = ?, action_note = 'SIMULATED UNBLOCK'
            WHERE ip_address = ? AND status = 'BLOCKED'
            """,
            (now_str, ip_clean),
        )
        if cur.rowcount == 0:
            raise ValueError(f"IP {ip_clean} is not currently in the simulated blocklist.")
    return {"ip_address": ip_clean, "status": "UNBLOCKED", "unblocked_at": now_str}


def get_blocked_ips(db_path: str = DB_PATH) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM blocked_ips ORDER BY id DESC LIMIT 200"
        ).fetchall()
    return [dict(r) for r in rows]


def get_detection_batches(limit: int = 50, db_path: str = DB_PATH) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM detection_results ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
