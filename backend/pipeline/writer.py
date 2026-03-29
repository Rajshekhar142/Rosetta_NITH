"""
writer.py
Saves cleaned nodes, predicted logs to SQLite nexus.db
"""

import sqlite3
import os
import pandas as pd

BASE    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE, "database", "nexus.db")


def get_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    return sqlite3.connect(DB_PATH)


def write(clean_nodes, clean_logs):
    conn = get_conn()

    # ── 1. NODES ──────────────────────────────────────────────
    clean_nodes.to_sql("nodes", conn, if_exists="replace", index=False)
    print(f"  [writer] nodes → {len(clean_nodes)} rows written")

    # ── 2. LOGS ───────────────────────────────────────────────
    clean_logs.to_sql("logs", conn, if_exists="replace", index=False)
    print(f"  [writer] logs  → {len(clean_logs)} rows written")

    conn.commit()
    conn.close()
    print(f"  [writer] nexus.db ready at: {DB_PATH}")


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from loader   import load
    from cleaner  import clean_nodes, clean_logs
    from detector import detect

    nodes, logs, schema = load()

    print("\n── Cleaning ──")
    cn, _ = clean_nodes(nodes)
    cl, _ = clean_logs(logs, schema)

    print("\n── Detecting ──")
    result, _ = detect(cl, cn)

    print("\n── Writing ──")
    write(cn, result)