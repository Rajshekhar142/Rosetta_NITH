"""
run_pipeline.py
Master runner — calls all pipeline steps in order.
Usage: python run_pipeline.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "pipeline"))

from loader   import load
from cleaner  import clean_nodes, clean_logs
from detector import detect
from writer   import write
from report   import build_report


def run():
    print("=" * 55)
    print("  OPERATION AEGIS — DATA PIPELINE")
    print("=" * 55)
    start = time.time()

    print("\n[STEP 1] Loading raw data...")
    nodes, logs, schema = load()

    print("\n[STEP 2] Cleaning...")
    cn, _ = clean_nodes(nodes)
    cl, _ = clean_logs(logs, schema)

    print("\n[STEP 3] Detecting threats...")
    result, model = detect(cl, cn)

    print("\n[STEP 4] Writing to nexus.db...")
    write(cn, result)

    print("\n[STEP 5] Building report...")
    report = build_report(cn, result)

    elapsed = round(time.time() - start, 2)
    print("\n" + "=" * 55)
    print(f"  PIPELINE COMPLETE in {elapsed}s")
    print(f"  Infected nodes   : {report['summary']['infected_nodes']}")
    print(f"  HTTP attacks     : {report['summary']['http_attacks']}")
    print(f"  Threats detected : {report['summary']['predicted_threats']}")
    print("=" * 55)

    return report


if __name__ == "__main__":
    run()