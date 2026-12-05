"""
Machine Learning Training & Evaluation Pipeline for DDoS Sentinel AI.

Trains and compares three supervised classifiers:
1. Random Forest Classifier
2. Decision Tree Classifier
3. Logistic Regression

Selects the best-performing model strictly from actual test-set evaluation metrics
(no hardcoded or fabricated results) and persists the model, scaler, imputer,
feature selector, and evaluation metrics JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime
from typing import Any

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.tree import DecisionTreeClassifier

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from utils.preprocessing import prepare_train_test_data


DEFAULT_DATASET_PATH = os.path.join(BASE_DIR, "dataset", "sample_dataset.csv")
MODELS_DIR = os.path.join(BASE_DIR, "models")
IMAGES_DIR = os.path.join(BASE_DIR, "static", "images")


def _generate_seaborn_charts(
    results: list[dict[str, Any]],
    best_model_name: str,
    images_dir: str,
) -> None:
    """Create dark-themed Matplotlib/Seaborn evaluation plots from real model metrics."""
    os.makedirs(images_dir, exist_ok=True)
    plt.style.use("dark_background")

    # 1. Metric comparison bar chart
    names = [r["name"] for r in results]
    metrics_df = pd.DataFrame({
        "Model": names,
        "Accuracy": [r["accuracy"] * 100 for r in results],
        "Precision": [r["precision"] * 100 for r in results],
        "Recall": [r["recall"] * 100 for r in results],
        "F1-Score": [r["f1_score"] * 100 for r in results],
    })
    melted = metrics_df.melt(id_vars="Model", var_name="Metric", value_name="Score (%)")

    fig, ax = plt.subplots(figsize=(9.5, 4.8), facecolor="#0b1222")
    ax.set_facecolor("#0b1222")
    palette = ["#00d4ff", "#10b981", "#f59e0b", "#a855f7"]
    sns.barplot(data=melted, x="Model", y="Score (%)", hue="Metric", palette=palette, ax=ax)
    ax.set_ylim(0, 108)
    ax.set_title(f"Model Evaluation Comparison (Selected: {best_model_name})", color="#e2e8f0", fontsize=12, pad=12)
    ax.grid(axis="y", color="#1e293b", linestyle="--", alpha=0.6)
    ax.legend(facecolor="#111b33", edgecolor="#1e293b", loc="lower right")
    plt.tight_layout()
    fig.savefig(os.path.join(images_dir, "model_comparison.png"), dpi=150, facecolor="#0b1222")
    plt.close(fig)

    # 2. Confusion matrices side-by-side
    fig, axes = plt.subplots(1, len(results), figsize=(12, 4), facecolor="#0b1222")
    if len(results) == 1:
        axes = [axes]
    for ax, res in zip(axes, results):
        ax.set_facecolor("#0b1222")
        cm = np.array(res["confusion_matrix"])
        sns.heatmap(
            cm,
            annot=True,
            fmt="d",
            cmap="Blues",
            cbar=False,
            xticklabels=["NORMAL", "DDoS"],
            yticklabels=["NORMAL", "DDoS"],
            ax=ax,
            linewidths=0.8,
            linecolor="#1e293b",
        )
        title_suffix = " ★" if res["name"] == best_model_name else ""
        ax.set_title(f"{res['name']}{title_suffix}", color="#38bdf8" if res["name"] == best_model_name else "#e2e8f0", fontsize=10)
        ax.set_xlabel("Predicted", color="#94a3b8")
        ax.set_ylabel("Actual", color="#94a3b8")
    plt.tight_layout()
    fig.savefig(os.path.join(images_dir, "confusion_matrices.png"), dpi=150, facecolor="#0b1222")
    plt.close(fig)


def train_and_evaluate(
    dataset_path: str = DEFAULT_DATASET_PATH,
    test_size: float = 0.2,
    k_features: int = 12,
    random_state: int = 42,
) -> dict[str, Any]:
    """Run leak-free preprocessing, train 3 models, evaluate, and save best artifacts."""
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    raw_df = pd.read_csv(dataset_path)
    X_train, X_test, y_train, y_test, prep = prepare_train_test_data(
        raw_df,
        test_size=test_size,
        k_features=k_features,
        random_state=random_state,
    )

    candidate_models = [
        (
            "Random Forest",
            RandomForestClassifier(
                n_estimators=120,
                max_depth=14,
                min_samples_split=4,
                random_state=random_state,
                n_jobs=-1,
            ),
        ),
        (
            "Decision Tree",
            DecisionTreeClassifier(
                max_depth=12,
                min_samples_split=5,
                random_state=random_state,
            ),
        ),
        (
            "Logistic Regression",
            LogisticRegression(
                max_iter=1000,
                C=1.0,
                random_state=random_state,
            ),
        ),
    ]

    trained_objects: dict[str, Any] = {}
    evaluation_results: list[dict[str, Any]] = []

    for name, model in candidate_models:
        start = time.perf_counter()
        model.fit(X_train, y_train)
        train_ms = (time.perf_counter() - start) * 1000.0

        y_pred = model.predict(X_test)
        y_prob = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else None

        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, zero_division=0))
        rec = float(recall_score(y_test, y_pred, zero_division=0))
        f1 = float(f1_score(y_test, y_pred, zero_division=0))
        roc = float(roc_auc_score(y_test, y_prob)) if y_prob is not None else None
        cm = confusion_matrix(y_test, y_pred).tolist()

        # Feature importance / absolute standardized coefficients
        selected_feats = prep["selected_features"]
        importances: list[dict[str, Any]] = []
        if hasattr(model, "feature_importances_"):
            pairs = zip(selected_feats, model.feature_importances_)
            importances = [
                {"feature": f, "importance": round(float(val), 4)}
                for f, val in sorted(pairs, key=lambda x: x[1], reverse=True)
            ]
        elif hasattr(model, "coef_"):
            abs_coef = np.abs(model.coef_[0])
            norm_coef = abs_coef / (np.sum(abs_coef) + 1e-12)
            pairs = zip(selected_feats, norm_coef)
            importances = [
                {"feature": f, "importance": round(float(val), 4)}
                for f, val in sorted(pairs, key=lambda x: x[1], reverse=True)
            ]

        trained_objects[name] = model
        evaluation_results.append({
            "name": name,
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "roc_auc": round(roc, 4) if roc is not None else None,
            "confusion_matrix": cm,
            "training_time_ms": round(train_ms, 2),
            "feature_importances": importances,
        })

    # Dynamically choose the best model by F1-score, then Accuracy, then ROC-AUC
    best_result = max(
        evaluation_results,
        key=lambda r: (r["f1_score"], r["accuracy"], r["roc_auc"] or 0.0),
    )
    best_name = best_result["name"]
    best_model = trained_objects[best_name]

    os.makedirs(MODELS_DIR, exist_ok=True)
    joblib.dump(best_model, os.path.join(MODELS_DIR, "best_model.pkl"))
    joblib.dump(prep["scaler"], os.path.join(MODELS_DIR, "scaler.pkl"))
    joblib.dump(prep["imputer"], os.path.join(MODELS_DIR, "imputer.pkl"))
    joblib.dump(prep["selector"], os.path.join(MODELS_DIR, "selector.pkl"))

    is_synthetic = os.path.basename(dataset_path) == "sample_dataset.csv"
    metadata: dict[str, Any] = {
        "trained_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "dataset_file": os.path.basename(dataset_path),
        "dataset_type": "Synthetic Demonstration Dataset (CIC-IDS2017 / CIC-DDoS2019 Schema)" if is_synthetic else "Custom / CIC Dataset",
        "is_synthetic_demo": is_synthetic,
        "test_size": test_size,
        "train_samples": prep["train_samples"],
        "test_samples": prep["test_samples"],
        "cleaning_summary": prep["cleaning_summary"],
        "all_features": prep["all_features"],
        "selected_features": prep["selected_features"],
        "feature_scores": prep["feature_scores"],
        "best_model_name": best_name,
        "best_model_metrics": best_result,
        "models": evaluation_results,
    }

    with open(os.path.join(MODELS_DIR, "training_metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)

    _generate_seaborn_charts(evaluation_results, best_name, IMAGES_DIR)
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train DDoS Sentinel AI ML models.")
    parser.add_argument("--dataset", default=DEFAULT_DATASET_PATH, help="Path to CSV dataset")
    parser.add_argument("--test-size", type=float, default=0.2, help="Test split fraction")
    parser.add_argument("--k-features", type=int, default=12, help="Number of SelectKBest features")
    args = parser.parse_args()

    summary = train_and_evaluate(
        dataset_path=args.dataset,
        test_size=args.test_size,
        k_features=args.k_features,
    )
    print("=" * 64)
    print("DDOS SENTINEL AI - MODEL TRAINING COMPLETE")
    print("=" * 64)
    print(f"Dataset          : {summary['dataset_file']} ({summary['dataset_type']})")
    print(f"Cleaning Summary : {summary['cleaning_summary']}")
    print(f"Selected Features: {', '.join(summary['selected_features'])}")
    print("-" * 64)
    for m in summary["models"]:
        print(
            f"{m['name']:20s} | Acc: {m['accuracy']*100:6.2f}% | Prec: {m['precision']*100:6.2f}% | "
            f"Rec: {m['recall']*100:6.2f}% | F1: {m['f1_score']*100:6.2f}% | CM: {m['confusion_matrix']}"
        )
    print("-" * 64)
    print(f"Best Performing Model Selected: {summary['best_model_name']}")
    print(f"Saved artifacts to: {MODELS_DIR}")


if __name__ == "__main__":
    main()
