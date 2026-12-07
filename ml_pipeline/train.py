"""Train and compare Logistic Regression, Random Forest, and XGBoost on URL features."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from ml_pipeline.dataset import generate_synthetic_dataset, load_url_dataset
from ml_pipeline.feature_extraction import FEATURE_NAMES, extract_features_dataframe

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"


def train_and_evaluate(
    csv_path: str | None = None,
    regenerate: bool = False,
    test_size: float = 0.2,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Train baseline and tree ensemble models, compare metrics, and persist best artifacts."""
    if regenerate and csv_path is None:
        generate_synthetic_dataset()

    df, dataset_name = load_url_dataset(csv_path=csv_path)
    X = extract_features_dataframe(df["url"].astype(str).tolist())
    y = df["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    candidates = {
        "Logistic Regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1000, random_state=random_state)),
            ]
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=14,
            min_samples_split=4,
            random_state=random_state,
            n_jobs=-1,
        ),
        "XGBoost": XGBClassifier(
            n_estimators=220,
            max_depth=6,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            random_state=random_state,
        ),
    }

    results: List[Dict[str, Any]] = []
    trained_models: Dict[str, Any] = {}

    for model_name, model in candidates.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        probs = model.predict_proba(X_test)[:, 1]

        metrics = {
            "model_name": model_name,
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
            "is_best": False,
        }
        results.append(metrics)
        trained_models[model_name] = model

    # Rank by F1-score, breaking ties with ROC-AUC and preferring tree models for SHAP speed
    preference = {"XGBoost": 3, "Random Forest": 2, "Logistic Regression": 1}
    best_entry = max(
        results,
        key=lambda r: (r["f1_score"], r["roc_auc"], r["accuracy"], preference.get(r["model_name"], 0)),
    )
    best_entry["is_best"] = True
    best_name = best_entry["model_name"]
    best_model = trained_models[best_name]

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = ARTIFACTS_DIR / "best_model.joblib"
    metrics_path = ARTIFACTS_DIR / "model_metrics.json"
    features_path = ARTIFACTS_DIR / "feature_names.json"

    joblib.dump(
        {
            "model_name": best_name,
            "model": best_model,
            "feature_names": FEATURE_NAMES,
            "background_sample": X_train.sample(min(100, len(X_train)), random_state=random_state).to_dict(
                orient="records"
            ),
        },
        model_path,
    )

    payload = {
        "dataset_name": dataset_name,
        "total_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "best_model": best_name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "models": results,
    }

    metrics_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    features_path.write_text(json.dumps(FEATURE_NAMES, indent=2), encoding="utf-8")

    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SentraShield URL Threat Detection models.")
    parser.add_argument(
        "--csv-path",
        type=str,
        default=None,
        help="Optional path to a custom CSV with 'url' and 'label' (0=benign, 1=malicious) columns.",
    )
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="Regenerate the built-in synthetic sample dataset before training.",
    )
    args = parser.parse_args()

    summary = train_and_evaluate(csv_path=args.csv_path, regenerate=args.regenerate)
    print(f"\nDataset: {summary['dataset_name']} ({summary['total_samples']} URLs)")
    print("-" * 78)
    print(f"{'Model':<22} {'Accuracy':>9} {'Precision':>10} {'Recall':>9} {'F1':>9} {'ROC-AUC':>9}")
    print("-" * 78)
    for row in summary["models"]:
        star = " *" if row["is_best"] else ""
        print(
            f"{row['model_name'] + star:<22} "
            f"{row['accuracy']:>9.4f} {row['precision']:>10.4f} "
            f"{row['recall']:>9.4f} {row['f1_score']:>9.4f} {row['roc_auc']:>9.4f}"
        )
    print("-" * 78)
    print(f"Best model saved: {summary['best_model']} -> {ARTIFACTS_DIR / 'best_model.joblib'}\n")


if __name__ == "__main__":
    main()
