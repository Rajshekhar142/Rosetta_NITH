"""
detector.py
Trains a Decision Tree on labeled infection data.
Predicts threat probability for every log row.
"""

import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report


def detect(logs, nodes):
    """
    Merges logs with node infection labels.
    Trains Decision Tree on http attack flag + response time.
    Returns logs with predicted_threat and confidence columns added.
    """

    # ── Merge infection label into logs ───────────────────────
    # system logs and node registry are merging.
    merged = logs.merge(
        nodes[["node_uuid", "is_infected"]],
        left_on  = "node_id",
        right_on = "node_uuid",
        how      = "left"
    )

    # ── Features and label ────────────────────────────────────
    features = ["is_http_attack", "response_time_ms"]
    # the critical feature with http attack being in binary as 200 as +ve and 206/429 as -ve...
    label    = "is_infected"

    # Drop rows where label is missing after merge
    merged = merged.dropna(subset=[label])
    merged[label] = merged[label].astype(bool)

    X = merged[features].astype(float)
    y = merged[label]

    # ── Train / Test split ────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    # ── Decision Tree ─────────────────────────────────────────
    model = DecisionTreeClassifier(
        max_depth    = 4,       # keep it simple and explainable
        random_state = 42,
    )
    model.fit(X_train, y_train)

    # ── Evaluate ──────────────────────────────────────────────
    y_pred = model.predict(X_test)
    print(f"  [detector] Training rows : {len(X_train)}")
    print(f"  [detector] Test rows     : {len(X_test)}")
    print(f"\n  [detector] Classification Report:")
    report = classification_report(y_test, y_pred, target_names=["Clean", "Infected"])
    for line in report.split("\n"):
        print(f"    {line}")

    # ── Feature importance ────────────────────────────────────
    importance = dict(zip(features, model.feature_importances_))
    print(f"  [detector] Feature importance:")
    for feat, score in importance.items():
        print(f"    {feat:25s} → {score:.4f}")

    # ── Predict on ALL logs ───────────────────────────────────
    merged["predicted_threat"]  = model.predict(X)
    merged["confidence"]        = model.predict_proba(X)[:, 1].round(4)

    print(f"\n  [detector] Threats predicted : {merged['predicted_threat'].sum()}")
    print(f"  [detector] Total rows        : {len(merged)}")

    return merged, model


if __name__ == "__main__":
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import loader
    import cleaner

    nodes, logs, schema = loader.load()

    print("\n── Cleaning ──")
    clean_n, _ = cleaner.clean_nodes(nodes)
    clean_l, _ = cleaner.clean_logs(logs, schema)

    print("\n── Detecting ──")
    result, model = detect(clean_l, clean_n)

    print("\n── Sample predictions ──")
    print(result[["node_id", "response_time_ms", "http_response_code",
                  "is_infected", "predicted_threat", "confidence"]].head(10).to_string())