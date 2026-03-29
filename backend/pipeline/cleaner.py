"""
cleaner.py
Cleans and enriches the raw DataFrames.
Returns clean nodes, clean logs, and a fix log.
"""

import pandas as pd
import base64

# the statistical cleaner...

ATTACK_CODES    = [429, 206]
# 429 ddos and 206 sleepers.. giving partial info..
RT_THRESHOLD    = 180       # ms — above this is behavioral anomaly
# the request time threshold...

def clean_nodes(nodes):
    df       = nodes.copy()
    # copy the nodes df..
    fix_log  = []
    # auditing what changed..

    # ── Extract Base64 serial from user_agent ─────────────────
    # Format: "AEGIS-Node/2.0 (Linux) <BASE64>"
    df["encoded_serial"] = df["user_agent"].apply(lambda ua: ua.strip().split(" ")[-1])
    # pick up that encode value ... 12 dig..

    def decode(s):
        try:
            return base64.b64decode(s).decode("utf-8")
        except Exception:
            return "UNREADABLE"
        # though an exception has been made it would be rarely the case it'll hit exception.
        # so u got eh decoded serial , question is don't know for what ..
        # maybe decoded vals could be identifed easily...

    df["decoded_serial"] = df["encoded_serial"].apply(decode)
    # working on a copy i see .. u create a encoded serial .. taking serial then applying a fn to transform the column's data with 
    # decoded value..

    # Flag malformed serials
    malformed = (df["decoded_serial"] == "UNREADABLE").sum()
    # potentially none ... since none would be "UNREADABLE"
    if malformed:
        fix_log.append({"issue": "Malformed Base64 serial", "count": malformed})
        print(f"  [cleaner] Malformed serials → {malformed}")

    print(f"  [cleaner] Nodes cleaned → {len(df)} rows")
    return df, fix_log

# so base64 decoded ...

def clean_logs(logs, schema):
    df      = logs.copy()
    fix_log = []
    # logs.. system logs the complex part where statistical analysis will be used.. 
    # ── Resolve rotating schema ───────────────────────────────
    # schema tells us: before time_start=5000 use load_val, after use L_V1
    # yeah so 0-4999 use load_val and after that use L_V1
    schema_sorted = schema.sort_values("time_start").reset_index(drop=True)
    # with schema we meant the changing schema and time start that start with 0 for load_val and start L_v1 from 5000....
    # what's the significance of load_val and l_v1 anyways?
    # meaningless only a play of rotating schema... 
    def get_active_value(row):
        active_col = schema_sorted.iloc[0]["active_column"]
        for _, sv in schema_sorted.iterrows():
            if row["log_id"] >= sv["time_start"]:
                active_col = sv["active_column"]
        return row.get(active_col, None)

    def get_schema_version(row):
        version = schema_sorted.iloc[0]["version"]
        for _, sv in schema_sorted.iterrows():
            if row["log_id"] >= sv["time_start"]:
                version = sv["version"]
        return f"v{version}"

    df["active_payload"]   = df.apply(get_active_value,   axis=1)
    df["schema_version"]   = df.apply(get_schema_version, axis=1)

    fix_log.append({"issue": "Schema resolved", "count": len(df)})
    print(f"  [cleaner] Schema v1 rows → {(df['schema_version']=='v1').sum()}")
    print(f"  [cleaner] Schema v2 rows → {(df['schema_version']=='v2').sum()}")

    # ── Flag attack HTTP codes ────────────────────────────────
    df["is_http_attack"] = df["http_response_code"].isin(ATTACK_CODES)
    http_attacks = df["is_http_attack"].sum()
    fix_log.append({"issue": "HTTP attack codes (429/206)", "count": int(http_attacks)})
    print(f"  [cleaner] HTTP attacks flagged → {http_attacks}")

    # ── Flag high response time ───────────────────────────────
    df["is_slow"] = df["response_time_ms"] > RT_THRESHOLD
    slow_count    = df["is_slow"].sum()
    fix_log.append({"issue": f"High response time (>{RT_THRESHOLD}ms)", "count": int(slow_count)})
    print(f"  [cleaner] Slow nodes flagged   → {slow_count}")

    # ── Combined threat flag ──────────────────────────────────
    df["is_threat"] = df["is_http_attack"] | df["is_slow"]
    print(f"  [cleaner] Total threats flagged → {df['is_threat'].sum()}")
    print(f"  [cleaner] Logs cleaned → {len(df)} rows")

    return df, fix_log


if __name__ == "__main__":
    import os, sys
    import loader

    nodes, logs, schema = loader.load()

    print("\n── Cleaning nodes ──")
    clean_n, nfixes = clean_nodes(nodes)

    print("\n── Cleaning logs ──")
    clean_l, lfixes = clean_logs(logs, schema)

    print("\n── Fix log ──")
    for f in nfixes + lfixes:
        print(f"  {f['issue']} → {f['count']}")

    print("\n── Sample clean logs ──")
    print(clean_l[["log_id", "node_id", "http_response_code",
                   "response_time_ms", "schema_version",
                   "is_http_attack", "is_slow", "is_threat"]].head(5).to_string())