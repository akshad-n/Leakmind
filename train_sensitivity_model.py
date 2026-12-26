"""
LeakMind Phase 5: Sensitive Data Model Training & Benchmark Evaluation
Trains the lightweight NLP sensitive content classifier on the sensitive-data corpus,
evaluates rule-based and hybrid detection using leak-free out-of-sample validation:
  1. 5-fold Stratified Cross-Validation (out-of-fold predictions across all samples)
  2. Stratified 75/25 Hold-Out Split
Only after evaluation is complete is the final production bundle fitted on the full
corpus and exported to saved_models/sensitivity/.

Operates completely independently from the CERT behavior module.
"""

import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, Any, List
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, accuracy_score, f1_score, confusion_matrix
from sklearn.model_selection import StratifiedKFold, train_test_split

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.sensitivity import (
    DataSensitivityClassifier,
    SensitiveRuleEngine,
    SensitivityLevel
)
from src.utils.logger import get_logger

logger = get_logger("leakmind.train_sensitivity")


def _new_untrained_detector() -> DataSensitivityClassifier:
    """Instantiates a clean detector without loading pre-trained artifacts from disk."""
    with tempfile.TemporaryDirectory() as tmpdir:
        return DataSensitivityClassifier(model_dir=tmpdir)


def _predict_rule_engine(texts: List[str]) -> List[str]:
    rule_engine = SensitiveRuleEngine()
    preds = []
    for txt in texts:
        res = rule_engine.evaluate_text(str(txt))
        score = res["aggregate_rule_score"]
        if score >= 85.0:
            preds.append("CRITICAL")
        elif score >= 60.0:
            preds.append("HIGH")
        elif score >= 30.0:
            preds.append("MEDIUM")
        else:
            preds.append("LOW")
    return preds


def train_and_evaluate_sensitivity(
    data_path: str = "data/raw/pii/sensitive_data.csv",
    save_dir: str = "saved_models/sensitivity",
    reports_dir: str = "reports"
):
    print("=" * 75)
    print("LEAKMIND PHASE 5: SENSITIVE DATA DETECTION TRAINING & BENCHMARK")
    print("=" * 75)

    save_path = Path(save_dir)
    save_path.mkdir(parents=True, exist_ok=True)
    rep_path = Path(reports_dir)
    rep_path.mkdir(parents=True, exist_ok=True)

    # 1. Ingest Sensitive Data Corpus
    if not os.path.exists(data_path):
        raise FileNotFoundError(f"Sensitive data corpus not found at: {data_path}")

    print(f"[1/4] Ingesting sensitive dataset from: {data_path}")
    df = pd.read_csv(data_path)
    texts = df["text"].astype(str).tolist()
    y_true = np.array(df["ground_truth_level"].astype(str).tolist(), dtype=object)
    classes = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    print(f"      Total records loaded: {len(df):,} samples across {df.shape[1]} columns")
    print(f"      Class distribution:\n{df['ground_truth_level'].value_counts().to_string()}")

    # 2. Deterministic Rule Engine Evaluation
    print("\n[2/4] Evaluating Deterministic Rule Engine (No Training)...")
    rule_preds = _predict_rule_engine(texts)
    rule_acc = accuracy_score(y_true, rule_preds)
    rule_f1 = f1_score(y_true, rule_preds, average="weighted", zero_division=0)

    # 3. Leak-Free Out-of-Sample Evaluation for Hybrid Engine
    print("\n[3/4] Running Leak-Free Evaluation (5-Fold Stratified CV + 75/25 Hold-Out)...")
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    oof_preds = np.empty(len(df), dtype=object)

    for fold_idx, (train_idx, val_idx) in enumerate(skf.split(texts, y_true), start=1):
        fold_detector = _new_untrained_detector()
        fold_detector.train(
            texts=[texts[i] for i in train_idx],
            labels=[str(y_true[i]) for i in train_idx]
        )
        for i in val_idx:
            _, level, _ = fold_detector.analyze_content(texts[i])
            oof_preds[i] = level.value

    oof_acc = accuracy_score(y_true, oof_preds)
    oof_f1 = f1_score(y_true, oof_preds, average="weighted", zero_division=0)
    oof_report = classification_report(y_true, oof_preds, output_dict=True, zero_division=0)
    oof_cm = confusion_matrix(y_true, oof_preds, labels=classes)

    # Stratified 75/25 Hold-Out Split (secondary check matching proposal description)
    X_tr, X_te, y_tr, y_te = train_test_split(
        texts, y_true, test_size=0.25, random_state=42, stratify=y_true
    )
    holdout_detector = _new_untrained_detector()
    holdout_detector.train(texts=X_tr, labels=list(y_tr))
    holdout_preds = [holdout_detector.analyze_content(t)[1].value for t in X_te]
    holdout_acc = accuracy_score(y_te, holdout_preds)
    holdout_f1 = f1_score(y_te, holdout_preds, average="weighted", zero_division=0)
    holdout_report = classification_report(y_te, holdout_preds, output_dict=True, zero_division=0)
    holdout_cm = confusion_matrix(y_te, holdout_preds, labels=classes)

    print("\n" + "-" * 65)
    print("OUT-OF-SAMPLE DETECTION ACCURACY & F1 COMPARISON:")
    print("-" * 65)
    print(f"  Rule Engine Alone (All 50)   : Accuracy = {rule_acc:.4f} ({rule_acc*100:.1f}%), Weighted F1 = {rule_f1:.4f}")
    print(f"  Hybrid Engine (5-Fold OOF)   : Accuracy = {oof_acc:.4f} ({oof_acc*100:.1f}%), Weighted F1 = {oof_f1:.4f}")
    print(f"  Hybrid Engine (75/25 Holdout): Accuracy = {holdout_acc:.4f} ({holdout_acc*100:.1f}%), Weighted F1 = {holdout_f1:.4f} (n={len(y_te)})")

    print("\n" + "-" * 65)
    print("HYBRID ENGINE 5-FOLD OUT-OF-FOLD CLASSIFICATION REPORT:")
    print("-" * 65)
    print(classification_report(y_true, oof_preds, zero_division=0))

    print("5-Fold OOF Confusion Matrix (Rows=True, Cols=Predicted):")
    print(f"Labels: {classes}")
    for i, row in enumerate(oof_cm):
        print(f"  {classes[i]:8s}: {row.tolist()}")

    # 4. Fit Final Production Bundle on Full Corpus (after evaluation)
    print("\n[4/4] Fitting & Exporting Final Production Bundle to saved_models/sensitivity/...")
    final_detector = _new_untrained_detector()
    final_detector.train(texts=texts, labels=list(y_true))
    final_detector.model_dir = save_path
    saved_artifacts = final_detector.save_model(str(save_path))
    for k, v in saved_artifacts.items():
        print(f"  [+] Saved {k:16s} -> {Path(v).name}")

    # Export Evaluation Report
    eval_report = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "dataset_samples": len(df),
        "evaluation_methodology": "5-fold Stratified Cross-Validation (out-of-fold) + 75/25 Stratified Hold-Out",
        "final_bundle_trained_on_full_corpus": True,
        "rule_engine": {
            "accuracy": round(float(rule_acc), 4),
            "weighted_f1": round(float(rule_f1), 4)
        },
        "hybrid_engine": {
            "accuracy": round(float(oof_acc), 4),
            "weighted_f1": round(float(oof_f1), 4),
            "detailed_metrics": oof_report,
            "confusion_matrix": oof_cm.tolist()
        },
        "hybrid_engine_holdout_25pct": {
            "test_samples": len(y_te),
            "train_samples": len(y_tr),
            "accuracy": round(float(holdout_acc), 4),
            "weighted_f1": round(float(holdout_f1), 4),
            "detailed_metrics": holdout_report,
            "confusion_matrix": holdout_cm.tolist()
        }
    }

    report_file1 = save_path / "sensitivity_evaluation_report.json"
    report_file2 = rep_path / "sensitivity_evaluation_report.json"
    with open(report_file1, "w", encoding="utf-8") as f:
        json.dump(eval_report, f, indent=2)
    with open(report_file2, "w", encoding="utf-8") as f:
        json.dump(eval_report, f, indent=2)

    print(f"\n[+] Saved evaluation report to: {report_file1}")
    print(f"[+] Saved evaluation report to: {report_file2}")
    print("=" * 75)
    print("PHASE 5 SENSITIVE DATA MODULE TRAINING COMPLETE!")
    print("=" * 75)


if __name__ == "__main__":
    train_and_evaluate_sensitivity()
