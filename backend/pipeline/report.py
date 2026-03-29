"""
report.py
Builds a summary report from the pipeline output.
Saves it to nexus.db as a single JSON row.
Flask serves this to the dashboard.
"""

import sqlite3
import json
import os
import pandas as pd

BASE    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE, "database", "nexus.db")


def build_report(clean_nodes, clean_logs):
    """
    Assembles report from cleaned nodes and predicted logs.
    """

    # ── SUMMARY ───────────────────────────────────────────────
    total_nodes      = len(clean_nodes)
    infected_nodes   = int(clean_nodes["is_infected"].sum())
    clean_nodes_count= total_nodes - infected_nodes

    total_logs       = len(clean_logs)
    http_attacks     = int(clean_logs["is_http_attack"].sum())
    slow_logs        = int(clean_logs["is_slow"].sum())
    predicted_threats= int(clean_logs["predicted_threat"].sum())

    summary = {
        "total_nodes":       total_nodes,
        "infected_nodes":    infected_nodes,
        "clean_nodes":       clean_nodes_count,
        "total_logs":        total_logs,
        "http_attacks":      http_attacks,
        "slow_logs":         slow_logs,
        "predicted_threats": predicted_threats,
    }

    # ── TOP INFECTED NODES ────────────────────────────────────
    # Nodes with most threat logs
    threat_logs = clean_logs[clean_logs["predicted_threat"] == True]
    top_infected = (
        threat_logs.groupby("node_id")
        .size()
        .reset_index(name="threat_count")
        .sort_values("threat_count", ascending=False)
        .head(10)
    )

    # Merge with node info
    top_infected = top_infected.merge(
        clean_nodes[["node_uuid", "decoded_serial", "is_infected"]],
        left_on  = "node_id",
        right_on = "node_uuid",
        how      = "left"
    )

    top_infected_list = top_infected[[
        "node_id", "decoded_serial", "threat_count", "is_infected"
    ]].to_dict(orient="records")

    # ── HTTP CODE BREAKDOWN ───────────────────────────────────
    http_breakdown = (
        clean_logs["http_response_code"]
        .value_counts()
        .reset_index()
        .rename(columns={"http_response_code": "code", "count": "count"})
        .to_dict(orient="records")
    )

    # ── SCHEMA VERSION BREAKDOWN ──────────────────────────────
    schema_breakdown = (
        clean_logs["schema_version"]
        .value_counts()
        .reset_index()
        .rename(columns={"schema_version": "version", "count": "count"})
        .to_dict(orient="records")
    )

    # ── ASSEMBLE ──────────────────────────────────────────────
    report = {
        "summary":          summary,
        "top_infected":     top_infected_list,
        "http_breakdown":   http_breakdown,
        "schema_breakdown": schema_breakdown,
    }

    # ── SAVE TO DB ────────────────────────────────────────────
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DROP TABLE IF EXISTS pipeline_report")
    conn.execute("""
        CREATE TABLE pipeline_report (
            id          INTEGER PRIMARY KEY,
            report_json TEXT NOT NULL,
            created_at  TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute(
        "INSERT INTO pipeline_report (report_json) VALUES (?)",
        (json.dumps(report),)
    )
    conn.commit()
    conn.close()

    print(f"  [report] Total nodes       : {total_nodes}")
    print(f"  [report] Infected nodes    : {infected_nodes}")
    print(f"  [report] HTTP attacks      : {http_attacks}")
    print(f"  [report] Predicted threats : {predicted_threats}")
    print(f"  [report] Report saved to nexus.db")

    return report


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from loader   import load
    from cleaner  import clean_nodes, clean_logs
    from detector import detect
    from writer   import write

    nodes, logs, schema = load()

    print("\n── Cleaning ──")
    cn, _ = clean_nodes(nodes)
    cl, _ = clean_logs(logs, schema)

    print("\n── Detecting ──")
    result, _ = detect(cl, cn)

    print("\n── Writing ──")
    write(cn, result)

    print("\n── Building Report ──")
    report = build_report(cn, result)

    print("\n── Report Summary ──")
    import json
    print(json.dumps(report["summary"], indent=2))

    print("\n── Top 5 Infected Nodes ──")
    for n in report["top_infected"][:5]:
        print(f"  node={n['node_id']} | serial={n['decoded_serial']} | threats={n['threat_count']}")