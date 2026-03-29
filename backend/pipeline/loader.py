"""
loader.py
Reads the 3 raw CSVs and returns them as DataFrames. Nothing else.
"""

import pandas as pd
import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET    = os.path.join(BASE, "Datasets", "Aegis")

NODE_CSV   = os.path.join(DATASET, "node_registry.csv")
LOGS_CSV   = os.path.join(DATASET, "system_logs.csv")
SCHEMA_CSV = os.path.join(DATASET, "schema_config.csv")


def load():
    nodes  = pd.read_csv(NODE_CSV)
    logs   = pd.read_csv(LOGS_CSV)
    schema = pd.read_csv(SCHEMA_CSV)

    print(f"[loader] node_registry → {len(nodes)} rows")
    print(f"[loader] system_logs   → {len(logs)} rows")
    print(f"[loader] schema_config → {len(schema)} rows")

    return nodes, logs, schema


if __name__ == "__main__":
    nodes, logs, schema = load()
    print("\nnodes columns  :", list(nodes.columns))
    print("logs columns   :", list(logs.columns))
    print("schema columns :", list(schema.columns))
    # What are the actual log_id ranges?
    print("32432")
    print(logs["log_id"].min(), logs["log_id"].max())