"""
app.py — OPERATION AEGIS Flask Backend
Run: python app.py

Runs pipeline on startup then serves 4 dashboard endpoints.
"""

import sqlite3
import json
import os
import sys
from flask import Flask, jsonify
from flask_cors import CORS


from run_pipeline import run as run_pipeline

app     = Flask(__name__)
CORS(app)

BASE    = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "database", "nexus.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def db_ready():
    try:
        conn = get_db()
        conn.execute("SELECT 1 FROM logs LIMIT 1")
        conn.close()
        return True
    except Exception:
        return False


# ══════════════════════════════════════════════════════════
# SYSTEM
# ══════════════════════════════════════════════════════════

@app.route("/api/ping")
def ping():
    return jsonify({
        "status":   "AEGIS online",
        "db_ready": db_ready(),
    })


@app.route("/api/run-pipeline", methods=["GET", "POST"])
def trigger_pipeline():
    try:
        run_pipeline()
        return jsonify({"status": "pipeline complete"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ══════════════════════════════════════════════════════════
# PANEL 1 — FORENSIC CITY MAP
# Returns all nodes with threat status
# ══════════════════════════════════════════════════════════

@app.route("/api/nodes")
def get_nodes():
    conn = get_db()

    nodes = conn.execute("SELECT * FROM nodes").fetchall()

    # Latest http code per node
    latest_http = conn.execute("""
        SELECT node_id, http_response_code
        FROM logs
        WHERE rowid IN (
            SELECT MAX(rowid) FROM logs GROUP BY node_id
        )
    """).fetchall()
    http_map = {r["node_id"]: r["http_response_code"] for r in latest_http}

    # Avg response time per node
    avg_rt = conn.execute("""
        SELECT node_id, AVG(response_time_ms) as avg_rt
        FROM logs GROUP BY node_id
    """).fetchall()
    rt_map = {r["node_id"]: round(r["avg_rt"], 2) for r in avg_rt}

    # Any predicted threats per node
    threats = conn.execute("""
        SELECT node_id, MAX(predicted_threat) as flagged
        FROM logs GROUP BY node_id
    """).fetchall()
    threat_map = {r["node_id"]: bool(r["flagged"]) for r in threats}

    result = []
    for node in nodes:
        nid = node["node_uuid"]
        result.append({
            "node_id":         nid,
            "decoded_serial":  node["decoded_serial"],
            "is_infected":     bool(node["is_infected"]),
            "http_status":     http_map.get(nid, 200),
            "avg_response_ms": rt_map.get(nid, 0),
            "is_threat":       threat_map.get(nid, False),
        })

    conn.close()
    return jsonify(result)


# ══════════════════════════════════════════════════════════
# PANEL 2 — SLEEPER HEATMAP
# Returns node_id + response_time for all logs
# ══════════════════════════════════════════════════════════

@app.route("/api/logs")
def get_logs():
    conn = get_db()
    rows = conn.execute("""
        SELECT node_id, log_id, response_time_ms, predicted_threat
        FROM logs ORDER BY log_id ASC
    """).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ══════════════════════════════════════════════════════════
# PANEL 3 — SCHEMA CONSOLE
# Shows which schema version is active
# ══════════════════════════════════════════════════════════

@app.route("/api/schema")
def get_schema():
    conn = get_db()

    latest = conn.execute("""
        SELECT schema_version FROM logs
        ORDER BY log_id DESC LIMIT 1
    """).fetchone()

    active = latest["schema_version"] if latest else "v0"

    breakdown = conn.execute("""
        SELECT schema_version, COUNT(*) as count
        FROM logs GROUP BY schema_version
    """).fetchall()

    conn.close()
    return jsonify({
        "active_version": active,
        "breakdown":      [dict(r) for r in breakdown],
    })


# ══════════════════════════════════════════════════════════
# PANEL 4 — ASSET REGISTRY
# Full node list with decoded serials and threat flag
# ══════════════════════════════════════════════════════════

@app.route("/api/assets")
def get_assets():
    conn = get_db()
    nodes = conn.execute("""
        SELECT node_uuid, decoded_serial, encoded_serial, is_infected
        FROM nodes ORDER BY node_uuid ASC
    """).fetchall()
    conn.close()
    return jsonify([dict(n) for n in nodes])


# ══════════════════════════════════════════════════════════
# PIPELINE REPORT
# ══════════════════════════════════════════════════════════

@app.route("/api/pipeline")
def get_pipeline_report():
    conn = get_db()
    try:
        row = conn.execute("""
            SELECT report_json, created_at FROM pipeline_report
            ORDER BY id DESC LIMIT 1
        """).fetchone()
        if not row:
            return jsonify({"error": "Pipeline not run yet"}), 404
        return jsonify({
            "report":     json.loads(row["report_json"]),
            "created_at": row["created_at"],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════
# STARTUP
# ══════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("\n[AEGIS] Running pipeline on startup...")
    run_pipeline()
    print("[AEGIS] Starting server on port 5000...\n")
    app.run(debug=True, port=5000)