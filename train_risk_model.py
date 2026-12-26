"""
LeakMind Phase 8: Multi-Evidence Risk Fusion Training & Evaluation
Integrates real multi-evidence outputs across:
  - Phase 4: Context-Aware Behavior Risk Engine (saved_models/behavior/)
  - Phase 5: Sensitive-Data & PII Detection Module (saved_models/sensitivity/)
  - Phase 6: Provenance Knowledge Graph (src/provenance.py, classical traversal - NO GNN)
  - Phase 7: Temporal & Graph Correlator (src/temporal.py, explainable rules)
  - Context features from CERT telemetry

Leak-Free Design:
  - ZERO label conditioning (no np.where(insider_label == 1, ...) anywhere).
  - Symmetric session event schema (data/processed/fusion_session_events.csv) across
    normal (CERT r1) and insider (CERT r4.2) user-days: excludes r4.2-only HTTP keywords
    that are absent in CERT r1.
  - Reports both 75/25 stratified hold-out AND 5-fold Stratified Cross-Validation.
  - Explicitly reports a robustness benchmark excluding historical_user_risk because
    user_historical_activity is a constant 10.0 placeholder for r4.2 rows in
    cert_context_supervised.csv.
"""

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    auc,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import StandardScaler
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.context_behavior import ContextAwareBehaviorDetector, DEFAULT_FEATURE_COLUMNS
from src.fusion import DEFAULT_FUSION_FEATURES
from src.provenance import ProvenanceKnowledgeGraph
from src.sensitivity import DataSensitivityClassifier
from src.temporal import TemporalLeakageCorrelator
from src.utils.logger import get_logger

logger = get_logger("leakmind.train_risk")

SESSION_EVENTS_PATH = "data/processed/fusion_session_events.csv"
FUSION_MATRIX_PATH = "data/processed/fusion_feature_matrix.csv"

CLOUD_OR_DROP_DOMAINS = {
    "wikileaks.org",
    "dropbox.com",
    "mega.nz",
    "drive.google.com",
    "onedrive.live.com",
    "pastebin.com",
    "anonfiles.com",
    "wetransfer.com",
    "box.com",
    "mediafire.com",
    "rapidshare.com",
    "sendspace.com",
}


def verify_feature_inventory() -> Dict[str, Dict[str, Any]]:
    """Documents each feature's origin module, data type, and known telemetry constraints."""
    potential_features = {
        "behavior_risk": {
            "origin": "Phase 4 Context-Aware Behavior Risk Engine (Isolation Forest + Context)",
            "type": "Continuous Score",
            "range": "[0.0, 100.0]",
            "exists_in_pipeline": True,
            "verification_source": "saved_models/behavior/ & src/context_behavior.py",
        },
        "sensitivity_risk": {
            "origin": "Phase 5 Sensitive-Data & PII Detection Module (computed on symmetric URLs)",
            "type": "Continuous Score",
            "range": "[0.0, 100.0]",
            "exists_in_pipeline": True,
            "verification_source": "saved_models/sensitivity/ & src/sensitivity.py (URL-only; CERT r1 lacks HTTP bodies & file.csv)",
        },
        "graph_risk": {
            "origin": "Phase 6 Provenance Knowledge Graph (per-session logon/device/http traversal - NO GNN)",
            "type": "Continuous Score",
            "range": "[0.0, 100.0]",
            "exists_in_pipeline": True,
            "verification_source": "src/provenance.py executed on fusion_session_events.csv",
        },
        "leakage_chain_score": {
            "origin": "Phase 7 Temporal & Graph Correlator (explainable multi-stage rules)",
            "type": "Continuous Score",
            "range": "[0.0, 100.0]",
            "exists_in_pipeline": True,
            "verification_source": "src/temporal.py executed on fusion_session_events.csv",
        },
        "destination_risk": {
            "origin": "Phase 4 Contextual Egress & External Drop Destination Analysis",
            "type": "Continuous Score",
            "range": "[0.0, 100.0]",
            "exists_in_pipeline": True,
            "verification_source": "cert_context_supervised.csv ['external_destination', 'web_activity']",
        },
        "historical_user_risk": {
            "origin": "Phase 4 User Historical Baseline & Activity Velocity Spikes",
            "type": "Continuous Score",
            "range": "[0.0, 100.0]",
            "exists_in_pipeline": True,
            "verification_source": "cert_context_supervised.csv ['user_historical_activity', 'after_hours_logon'] (CAUTION: r4.2 placeholder=10.0)",
        },
        "after_hours_activity": {
            "origin": "Phase 1 Preprocessing & CERT Telemetry (Logon + USB + Web)",
            "type": "Integer Count",
            "range": "[0, inf)",
            "exists_in_pipeline": True,
            "verification_source": "cert_context_supervised.csv ['after_hours_activity']",
        },
        "usb_activity": {
            "origin": "Phase 1 Preprocessing & CERT Telemetry (Device Connect/Disconnect)",
            "type": "Integer Count",
            "range": "[0, inf)",
            "exists_in_pipeline": True,
            "verification_source": "cert_context_supervised.csv ['usb_usage']",
        },
        "new_device": {
            "origin": "Phase 4 Context Engine (First-Time Workstation Access)",
            "type": "Binary Indicator",
            "range": "{0, 1}",
            "exists_in_pipeline": True,
            "verification_source": "cert_context_supervised.csv ['new_device']",
        },
        "external_destination": {
            "origin": "Phase 4 Context Engine (Cloud Upload / File-Sharing / Leak Site)",
            "type": "Binary Indicator",
            "range": "{0, 1}",
            "exists_in_pipeline": True,
            "verification_source": "cert_context_supervised.csv ['external_destination']",
        },
    }

    print("\n" + "=" * 80)
    print("STEP 1: MULTI-EVIDENCE FEATURE INVENTORY & VERIFICATION")
    print("=" * 80)
    print(f"{'Feature Name':24s} {'Pipeline Origin':44s} {'Type':18s}")
    print("-" * 88)
    for feat_name, meta in potential_features.items():
        print(f"{feat_name:24s} {meta['origin'][:42]:44s} {meta['type']:18s}")

    return potential_features


def _compute_real_session_evidence(
    sup_df: pd.DataFrame,
    events_df: pd.DataFrame,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    Executes the actual Phase 5 (Sensitivity), Phase 6 (Provenance Graph), and
    Phase 7 (Temporal Correlator) engines on every (user, day) session using
    identical symmetric columns (no insider_label access, no r4.2-only keywords).
    """
    events_df = events_df.copy()
    events_df["url"] = events_df["url"].fillna("").astype(str)
    events_df["action"] = events_df["action"].fillna("").astype(str)
    events_df["user"] = events_df["user"].astype(str)
    events_df["day"] = events_df["day"].astype(str)

    grouped = {
        key: grp.sort_values("timestamp")
        for key, grp in events_df.groupby(["user", "day"])
    }

    sens_detector = DataSensitivityClassifier("saved_models/sensitivity")
    correlator = TemporalLeakageCorrelator(
        usb_window_minutes=10.0,
        copy_window_minutes=15.0,
        egress_window_minutes=75.0,
        session_window_minutes=120.0,
        alert_score_threshold=60.0,
    )

    sens_scores = np.zeros(len(sup_df), dtype=float)
    graph_scores = np.zeros(len(sup_df), dtype=float)
    temp_scores = np.zeros(len(sup_df), dtype=float)

    for idx, (_, row) in enumerate(sup_df.iterrows()):
        u = str(row["user"])
        d = str(row["day"])
        sub = grouped.get((u, d))
        if sub is None or sub.empty:
            continue

        # Phase 5: Scan symmetric URL strings only (no HTTP body/keywords in CERT r1)
        max_sens = 0.0
        for url in sub.loc[sub["url"] != "", "url"]:
            s_val, _, _ = sens_detector.analyze_content(url)
            if s_val > max_sens:
                max_sens = float(s_val)
        sens_scores[idx] = round(max_sens, 2)

        # Phase 6: Construct per-session provenance graph from observed events
        pkg = ProvenanceKnowledgeGraph()
        pkg.add_entity(u, "User")
        for _, er in sub.iterrows():
            et = str(er["event_type"]).lower()
            pc = str(er["pc"]) if pd.notna(er["pc"]) else "UNKNOWN_PC"
            act = str(er["action"]).lower()
            url = str(er["url"])
            ts = str(er["timestamp"])
            pkg.add_entity(pc, "Device")
            if et == "logon":
                pkg.add_provenance_relation(u, "User", "LOGGED_INTO", pc, "Device", ts)
            elif et == "device":
                pkg.add_provenance_relation(u, "User", "LOGGED_INTO", pc, "Device", ts)
                if "connect" in act and "disconnect" not in act:
                    pkg.add_provenance_relation(pc, "Device", "CONNECTED_USB", f"USB_{pc}", "USB", ts)
            elif et == "http" and url:
                dom = urlparse(url).netloc.lower().removeprefix("www.") or url[:40]
                if any(cd in dom for cd in CLOUD_OR_DROP_DOMAINS):
                    pkg.add_provenance_relation(pc, "Device", "UPLOADED_TO_CLOUD", dom, "Cloud", ts)
                else:
                    pkg.add_provenance_relation(pc, "Device", "CONNECTED_IP", dom, "IP", ts)
        graph_scores[idx] = float(pkg.extract_graph_features(u)["graph_risk"])

        # Phase 7: Temporal multi-stage incident correlation
        incidents = correlator.detect_incidents(sub.to_dict(orient="records"))
        temp_scores[idx] = float(max((inc["leakage_chain_score"] for inc in incidents), default=0.0))

    return sens_scores, graph_scores, temp_scores


def build_multimodal_dataset(
    data_path: str = "data/processed/cert_context_supervised.csv",
    session_events_path: str = SESSION_EVENTS_PATH,
    cache_path: Optional[str] = FUSION_MATRIX_PATH,
    use_cache: bool = False,
) -> Tuple[pd.DataFrame, List[str]]:
    """
    Constructs the leak-free integrated multi-evidence feature matrix using real
    outputs from Phases 4, 5, 6, and 7. Never reads insider_label when computing features.
    """
    if use_cache and cache_path and Path(cache_path).exists():
        df_cached = pd.read_csv(cache_path)
        if all(c in df_cached.columns for c in ["user", "day", "insider_label"] + DEFAULT_FUSION_FEATURES):
            return df_cached, DEFAULT_FUSION_FEATURES

    if not Path(session_events_path).exists():
        raise FileNotFoundError(
            f"Symmetric session events file not found: {session_events_path}. "
            "Extract matching r1 + r4.2 (user, day) events before training."
        )

    df = pd.read_csv(data_path)
    events_df = pd.read_csv(session_events_path)

    # Phase 4: Context-Aware Behavior Risk
    detector = ContextAwareBehaviorDetector()
    detector.load_model("saved_models/behavior")
    _, ctx_risks = detector.predict(df[DEFAULT_FEATURE_COLUMNS].copy())

    # Phases 5, 6, 7: Real engine outputs on symmetric (user, day) events
    sens_risks, graph_risks, chain_scores = _compute_real_session_evidence(df, events_df)

    df_fused = pd.DataFrame()
    df_fused["user"] = df["user"].astype(str)
    df_fused["day"] = df["day"].astype(str)
    df_fused["behavior_risk"] = np.round(ctx_risks, 2)
    df_fused["sensitivity_risk"] = sens_risks
    df_fused["graph_risk"] = graph_risks
    df_fused["leakage_chain_score"] = chain_scores
    df_fused["destination_risk"] = np.clip(
        df["external_destination"].values * 75.0 + (df["web_activity"].values > 10) * 15.0,
        0.0,
        100.0,
    )
    df_fused["historical_user_risk"] = np.clip(
        df["user_historical_activity"].values * 3.0 + df["after_hours_logon"].values * 15.0,
        0.0,
        100.0,
    )
    df_fused["after_hours_activity"] = df["after_hours_activity"].values
    df_fused["usb_activity"] = df["usb_usage"].values
    df_fused["new_device"] = df["new_device"].values
    df_fused["external_destination"] = df["external_destination"].values

    # Target label attached strictly after all feature computation completes.
    df_fused["insider_label"] = df["insider_label"].astype(int).values

    if cache_path:
        Path(cache_path).parent.mkdir(parents=True, exist_ok=True)
        df_fused.to_csv(cache_path, index=False)

    return df_fused, DEFAULT_FUSION_FEATURES


def evaluate_classifier_performance(
    y_true: np.ndarray,
    probs: np.ndarray,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    """Computes standard classification and ranking metrics."""
    preds = (probs >= threshold).astype(int)
    cm = confusion_matrix(y_true, preds)
    tn, fp, fn, tp = cm.ravel()

    accuracy = float(accuracy_score(y_true, preds))
    precision = float(precision_score(y_true, preds, zero_division=0))
    recall = float(recall_score(y_true, preds, zero_division=0))
    f1 = float(f1_score(y_true, preds, zero_division=0))
    roc_auc = float(roc_auc_score(y_true, probs))

    prec_arr, rec_arr, _ = precision_recall_curve(y_true, probs)
    pr_auc = float(auc(rec_arr, prec_arr))

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def _make_classifiers() -> Dict[str, Any]:
    return {
        "Logistic Regression": LogisticRegression(C=1.0, max_iter=1000, random_state=42),
        "Random Forest": RandomForestClassifier(
            n_estimators=100, max_depth=5, min_samples_split=2, random_state=42
        ),
        "XGBoost": xgb.XGBClassifier(
            n_estimators=100,
            max_depth=4,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.6,
            colsample_bynode=0.6,
            random_state=42,
            eval_metric="logloss",
        ),
    }


def _run_cv_benchmark(
    X: pd.DataFrame,
    y: np.ndarray,
    feature_cols: List[str],
    n_splits: int = 5,
) -> Dict[str, Dict[str, Any]]:
    """Computes out-of-fold 5-fold Stratified CV metrics for all 3 classifiers."""
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    results = {}
    X_vals = X[feature_cols].values

    for name in ["Logistic Regression", "Random Forest", "XGBoost"]:
        oof_probs = np.zeros(len(y), dtype=float)
        for tr_idx, va_idx in skf.split(X_vals, y):
            clf = _make_classifiers()[name]
            if name == "Logistic Regression":
                sc = StandardScaler()
                X_tr = sc.fit_transform(X_vals[tr_idx])
                X_va = sc.transform(X_vals[va_idx])
            else:
                X_tr = X_vals[tr_idx]
                X_va = X_vals[va_idx]
            clf.fit(X_tr, y[tr_idx])
            oof_probs[va_idx] = clf.predict_proba(X_va)[:, 1]
        results[name] = evaluate_classifier_performance(y, oof_probs)
    return results


def run_training_pipeline(
    data_path: str = "data/processed/cert_context_supervised.csv",
    session_events_path: str = SESSION_EVENTS_PATH,
    save_dir: str = "saved_models/risk",
    reports_dir: str = "reports",
) -> Dict[str, Any]:
    """Main leak-free training and benchmarking pipeline for Phase 8."""
    print("=" * 80)
    print("LEAKMIND PHASE 8: LEAK-FREE MULTI-EVIDENCE RISK FUSION PIPELINE")
    print("=" * 80)

    save_path = Path(save_dir)
    save_path.mkdir(parents=True, exist_ok=True)
    rep_path = Path(reports_dir)
    rep_path.mkdir(parents=True, exist_ok=True)

    # 1. Feature Inventory
    feature_inventory = verify_feature_inventory()

    # 2. Build Real Multi-Evidence Matrix (NO label conditioning)
    print("\n[2/6] Building Real Multi-Evidence Matrix from Phases 4, 5, 6, 7...")
    df_fused, feature_cols = build_multimodal_dataset(
        data_path=data_path,
        session_events_path=session_events_path,
        cache_path=FUSION_MATRIX_PATH,
        use_cache=False,
    )
    print(f"      Total Samples: {len(df_fused)} (Normal: {(df_fused['insider_label'] == 0).sum()}, Insider: {(df_fused['insider_label'] == 1).sum()})")
    print(f"      Saved matrix : {FUSION_MATRIX_PATH}")
    print("\n      Real evidence feature means (Normal vs Insider):")
    for col in feature_cols:
        m0 = df_fused.loc[df_fused["insider_label"] == 0, col].mean()
        m1 = df_fused.loc[df_fused["insider_label"] == 1, col].mean()
        print(f"        {col:24s}: normal={m0:6.2f}  insider={m1:6.2f}")

    # 3. Stratified Train/Test Split (75/25)
    print("\n[3/6] Creating Stratified Train/Test Split (75% Train, 25% Test, Seed 42)...")
    train_df, test_df = train_test_split(
        df_fused,
        test_size=0.25,
        random_state=42,
        stratify=df_fused["insider_label"],
    )
    X_train = train_df[feature_cols].copy()
    y_train = train_df["insider_label"].values
    X_test = test_df[feature_cols].copy()
    y_test = test_df["insider_label"].values

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 4. Train and Compare Models (Hold-out + 5-Fold Stratified CV)
    print("\n[4/6] Training Classifiers (Hold-Out & 5-Fold Stratified CV)...")
    clfs = _make_classifiers()
    model_results = {}

    lr_model = clfs["Logistic Regression"]
    lr_model.fit(X_train_scaled, y_train)
    model_results["Logistic Regression"] = evaluate_classifier_performance(
        y_test, lr_model.predict_proba(X_test_scaled)[:, 1]
    )

    rf_model = clfs["Random Forest"]
    rf_model.fit(X_train.values, y_train)
    model_results["Random Forest"] = evaluate_classifier_performance(
        y_test, rf_model.predict_proba(X_test.values)[:, 1]
    )

    xgb_model = clfs["XGBoost"]
    xgb_model.fit(X_train.values, y_train)
    model_results["XGBoost"] = evaluate_classifier_performance(
        y_test, xgb_model.predict_proba(X_test.values)[:, 1]
    )

    cv_results = _run_cv_benchmark(df_fused, df_fused["insider_label"].values, feature_cols, n_splits=5)

    # Robustness check excluding historical_user_risk (constant r4.2 placeholder=10.0)
    cols_no_hist = [c for c in feature_cols if c != "historical_user_risk"]
    cv_no_hist = _run_cv_benchmark(df_fused, df_fused["insider_label"].values, cols_no_hist, n_splits=5)

    print("\n" + "=" * 95)
    print("HOLD-OUT TEST SPLIT (n=35) — LEAK-FREE REAL EVIDENCE")
    print("=" * 95)
    print(f"{'Classifier':22s} {'Acc':8s} {'Prec':8s} {'Rec':8s} {'F1':8s} {'ROC-AUC':9s} {'PR-AUC':9s} {'FPR':8s} {'FNR':8s}")
    print("-" * 95)
    for name, m in model_results.items():
        print(
            f"{name:22s} {m['accuracy']:6.4f}  {m['precision']:6.4f}  {m['recall']:6.4f}  "
            f"{m['f1']:6.4f}  {m['roc_auc']:7.4f}  {m['pr_auc']:7.4f}  {m['fpr']:6.4f}  {m['fnr']:6.4f}"
        )

    print("\n" + "=" * 95)
    print("5-FOLD STRATIFIED CV (OOF, n=140) — ALL 10 FEATURES")
    print("=" * 95)
    print(f"{'Classifier':22s} {'Acc':8s} {'Prec':8s} {'Rec':8s} {'F1':8s} {'ROC-AUC':9s} {'PR-AUC':9s} {'FPR':8s} {'FNR':8s}")
    print("-" * 95)
    for name, m in cv_results.items():
        print(
            f"{name:22s} {m['accuracy']:6.4f}  {m['precision']:6.4f}  {m['recall']:6.4f}  "
            f"{m['f1']:6.4f}  {m['roc_auc']:7.4f}  {m['pr_auc']:7.4f}  {m['fpr']:6.4f}  {m['fnr']:6.4f}"
        )

    print("\n" + "=" * 95)
    print("5-FOLD STRATIFIED CV (OOF, n=140) — EXCLUDING historical_user_risk (r4.2 placeholder check)")
    print("=" * 95)
    for name, m in cv_no_hist.items():
        print(
            f"{name:22s} {m['accuracy']:6.4f}  {m['precision']:6.4f}  {m['recall']:6.4f}  "
            f"{m['f1']:6.4f}  {m['roc_auc']:7.4f}  {m['pr_auc']:7.4f}  {m['fpr']:6.4f}  {m['fnr']:6.4f}"
        )

    # 5. Ablation Study (5-Fold OOF + Hold-Out for robustness)
    print("\n[5/6] Performing Multi-Evidence Ablation Study (5-Fold Stratified OOF)...")
    ablation_definitions = {
        "1. Behavior only": [
            "behavior_risk", "after_hours_activity", "usb_activity", "historical_user_risk", "new_device"
        ],
        "2. Behavior + Sensitive Data": [
            "behavior_risk", "after_hours_activity", "usb_activity", "historical_user_risk", "new_device",
            "sensitivity_risk"
        ],
        "3. Behavior + Sensitive Data + Provenance": [
            "behavior_risk", "after_hours_activity", "usb_activity", "historical_user_risk", "new_device",
            "sensitivity_risk", "graph_risk", "destination_risk", "external_destination"
        ],
        "4. All evidence + Temporal Correlation": [
            "behavior_risk", "after_hours_activity", "usb_activity", "historical_user_risk", "new_device",
            "sensitivity_risk", "graph_risk", "destination_risk", "external_destination", "leakage_chain_score"
        ],
        "5. All evidence + XGBoost": [
            "behavior_risk", "after_hours_activity", "usb_activity", "historical_user_risk", "new_device",
            "sensitivity_risk", "graph_risk", "destination_risk", "external_destination", "leakage_chain_score"
        ],
    }

    ablation_results = {}
    ablation_cv_results = {}
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    y_all = df_fused["insider_label"].values

    print(f"{'Ablation Level':44s} {'Feats':6s} {'OOF Acc':8s} {'OOF F1':8s} {'OOF ROC':8s} {'OOF FPR':8s} {'HO F1':8s}")
    print("-" * 96)
    for level_name, feats in ablation_definitions.items():
        use_xgb = "XGBoost" in level_name

        def _build_clf():
            if use_xgb:
                return xgb.XGBClassifier(
                    n_estimators=100,
                    max_depth=4,
                    learning_rate=0.05,
                    subsample=0.8,
                    colsample_bytree=0.6,
                    colsample_bynode=0.6,
                    random_state=42,
                    eval_metric="logloss",
                )
            return RandomForestClassifier(n_estimators=100, max_depth=5, random_state=42)

        # Hold-out split metric
        clf_ho = _build_clf()
        clf_ho.fit(train_df[feats].values, y_train)
        m_ho = evaluate_classifier_performance(y_test, clf_ho.predict_proba(test_df[feats].values)[:, 1])
        m_ho["feature_count"] = len(feats)
        m_ho["features"] = feats
        ablation_results[level_name] = m_ho

        # 5-fold OOF metric
        oof_p = np.zeros(len(y_all), dtype=float)
        X_abl = df_fused[feats].values
        for tr_idx, va_idx in skf.split(X_abl, y_all):
            c = _build_clf()
            c.fit(X_abl[tr_idx], y_all[tr_idx])
            oof_p[va_idx] = c.predict_proba(X_abl[va_idx])[:, 1]
        m_cv = evaluate_classifier_performance(y_all, oof_p)
        m_cv["feature_count"] = len(feats)
        m_cv["features"] = feats
        ablation_cv_results[level_name] = m_cv

        print(
            f"{level_name:44s} {len(feats):4d}  {m_cv['accuracy']:6.4f}  {m_cv['f1']:6.4f}  "
            f"{m_cv['roc_auc']:6.4f}  {m_cv['fpr']:6.4f}  {m_ho['f1']:6.4f}"
        )

    # 6. Export Artifacts
    print("\n[6/6] Exporting Saved Model Artifacts & Evaluation Reports...")
    xgb_json_file = save_path / "xgboost_model.json"
    xgb_model.save_model(str(xgb_json_file))

    prep_file = save_path / "preprocessing.joblib"
    joblib.dump(scaler, prep_file)

    feat_file = save_path / "feature_columns.json"
    with open(feat_file, "w", encoding="utf-8") as f:
        json.dump(
            {
                "feature_columns": feature_cols,
                "feature_count": len(feature_cols),
                "description": "Multi-Evidence Risk Fusion Feature Ordering (Leak-Free Real Evidence)",
            },
            f,
            indent=2,
        )

    joblib.dump(rf_model, save_path / "random_forest_model.joblib")
    joblib.dump(lr_model, save_path / "logistic_regression_model.joblib")

    conf_file = save_path / "config.json"
    config_data = {
        "engine": "MultiEvidenceRiskFusion",
        "primary_model": "xgboost",
        "target_leakage_removed": True,
        "xgboost_file": "xgboost_model.json",
        "random_forest_file": "random_forest_model.joblib",
        "logistic_regression_file": "logistic_regression_model.joblib",
        "preprocessing_file": "preprocessing.joblib",
        "feature_columns_file": "feature_columns.json",
        "feature_count": len(feature_cols),
        "training_samples": len(train_df),
        "test_samples": len(test_df),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "model_metrics": model_results,
        "cv_5fold_metrics": cv_results,
    }
    with open(conf_file, "w", encoding="utf-8") as f:
        json.dump(config_data, f, indent=2)

    full_report = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "target_leakage_removed": True,
        "evidence_source_notes": (
            "All four evidence scores (behavior_risk, sensitivity_risk, graph_risk, leakage_chain_score) "
            "are computed directly by Phases 4-7 on symmetric (user, day) events (CERT r1 logon/device/http "
            "and CERT r4.2 logon/device/http without r4.2-only HTTP keywords). No insider_label conditioning is used."
        ),
        "data_limitations": [
            "CERT r1 lacks file.csv and HTTP payload/keywords, so sensitivity_risk on CERT reflects URL strings only.",
            "In cert_context_supervised.csv, user_historical_activity is a constant placeholder (10.0) for all 70 r4.2 insider rows; robustness metrics without historical_user_risk are reported separately.",
            "r4.2-2 insider rows (30/70) come from scenario snippets containing HTTP browsing without same-day logon records, whereas all 70 r1 normal rows contain logon records.",
            "Total cohort size is 140 user-days (70 normal / 70 insider); 5-fold stratified OOF metrics are reported alongside the 35-sample hold-out split.",
        ],
        "feature_inventory": feature_inventory,
        "dataset": {
            "total_samples": len(df_fused),
            "train_samples": len(train_df),
            "test_samples": len(test_df),
            "normal_instances": int((df_fused["insider_label"] == 0).sum()),
            "insider_instances": int((df_fused["insider_label"] == 1).sum()),
            "feature_columns": feature_cols,
            "session_events_source": session_events_path,
            "cached_matrix_path": FUSION_MATRIX_PATH,
        },
        "model_comparison": model_results,
        "model_comparison_cv_5fold": cv_results,
        "model_comparison_cv_5fold_without_historical_user_risk": cv_no_hist,
        "ablation_study": ablation_results,
        "ablation_study_cv_5fold": ablation_cv_results,
    }

    with open(save_path / "fusion_report.json", "w", encoding="utf-8") as f:
        json.dump(full_report, f, indent=2)
    with open(rep_path / "phase8_fusion_report.json", "w", encoding="utf-8") as f:
        json.dump(full_report, f, indent=2)

    print(f"    [+] Saved XGBoost model   : {xgb_json_file}")
    print(f"    [+] Saved fusion matrix   : {FUSION_MATRIX_PATH}")
    print(f"    [+] Saved fusion reports  : {rep_path / 'phase8_fusion_report.json'}")
    print("=" * 80)
    print("PHASE 8 LEAK-FREE MULTI-EVIDENCE RISK FUSION PIPELINE COMPLETE!")
    print("=" * 80)
    return full_report


if __name__ == "__main__":
    run_training_pipeline()
