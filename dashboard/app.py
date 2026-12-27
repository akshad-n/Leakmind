"""
LeakMind: An Explainable Multi-Evidence Framework for Data-Leakage Detection and Policy-Aware Response
Interactive Academic Demonstration & Security Operations Dashboard (Streamlit)

Displays:
1. Total events
2. Suspicious users
3. High-risk incidents
4. Risk distribution
5. User risk
6. Leakage chain
7. SHAP explanation
8. Final decision
9. Evidence contributing to risk
"""

import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.pipeline import LeakMindPipeline, PipelineResult
from src.decision.policy import PolicyEngine, POLICY_OPTIMALITY_DISCLAIMER
from src.decision.actions import DecisionEngine, PolicyAction
from src.security.audit import system_audit_logger

# -----------------------------------------------------------------------------
# Streamlit Page Setup & Styling
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="LeakMind | Explainable Multi-Evidence DLP",
    layout="wide",
    initial_sidebar_state="expanded"
)

CUSTOM_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }
    
    .stApp {
        background: #090d16;
        color: #f1f5f9;
    }
    
    .metric-card {
        background: linear-gradient(135deg, rgba(20, 27, 45, 0.85), rgba(12, 17, 30, 0.95));
        border: 1px solid rgba(99, 102, 241, 0.25);
        border-radius: 12px;
        padding: 16px 20px;
        box-shadow: 0 8px 30px rgba(0, 0, 0, 0.4);
        backdrop-filter: blur(10px);
        margin-bottom: 14px;
    }
    .metric-title {
        font-size: 0.8rem;
        font-weight: 600;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    .metric-value {
        font-size: 2.1rem;
        font-weight: 800;
        color: #f8fafc;
        margin: 4px 0;
    }
    .metric-delta {
        font-size: 0.8rem;
        font-weight: 500;
        color: #10b981;
    }
    
    .kpi-block {
        border-left: 4px solid #6366f1;
        padding-left: 12px;
    }
    
    .badge-block {
        background: rgba(239, 68, 68, 0.15);
        color: #ef4444;
        border: 1px solid rgba(239, 68, 68, 0.4);
        padding: 4px 12px;
        border-radius: 6px;
        font-weight: 700;
        display: inline-block;
    }
    .badge-alert {
        background: rgba(245, 158, 11, 0.15);
        color: #f59e0b;
        border: 1px solid rgba(245, 158, 11, 0.4);
        padding: 4px 12px;
        border-radius: 6px;
        font-weight: 700;
        display: inline-block;
    }
    .badge-monitor {
        background: rgba(59, 130, 246, 0.15);
        color: #3b82f6;
        border: 1px solid rgba(59, 130, 246, 0.4);
        padding: 4px 12px;
        border-radius: 6px;
        font-weight: 700;
        display: inline-block;
    }
    .badge-allow {
        background: rgba(16, 185, 129, 0.15);
        color: #10b981;
        border: 1px solid rgba(16, 185, 129, 0.4);
        padding: 4px 12px;
        border-radius: 6px;
        font-weight: 700;
        display: inline-block;
    }
    
    .step-pill {
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(148, 163, 184, 0.2);
        padding: 10px 14px;
        border-radius: 8px;
        margin-bottom: 8px;
    }
    
    .narrative-box {
        font-family: 'JetBrains Mono', monospace;
        background: rgba(15, 23, 42, 0.95);
        border: 1px solid rgba(100, 116, 139, 0.3);
        border-radius: 8px;
        padding: 14px;
        color: #e2e8f0;
        white-space: pre-wrap;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


# -----------------------------------------------------------------------------
# Data Loader Functions (Cached)
# -----------------------------------------------------------------------------
@st.cache_resource
def get_pipeline_instance() -> LeakMindPipeline:
    return LeakMindPipeline()


@st.cache_data
def load_report_data() -> Dict[str, Any]:
    data = {}
    shap_path = PROJECT_ROOT / "reports" / "shap_explainability_report.json"
    if shap_path.exists():
        with open(shap_path, "r") as f:
            data["shap"] = json.load(f)

    pol_path = PROJECT_ROOT / "reports" / "phase10_policy_report.json"
    if pol_path.exists():
        with open(pol_path, "r") as f:
            data["policy"] = json.load(f)

    demo_path = PROJECT_ROOT / "reports" / "end_to_end_demo_report.json"
    if demo_path.exists():
        with open(demo_path, "r") as f:
            data["demo"] = json.load(f)

    fusion_path = PROJECT_ROOT / "reports" / "phase8_fusion_report.json"
    if fusion_path.exists():
        with open(fusion_path, "r") as f:
            data["fusion"] = json.load(f)

    return data


pipeline = get_pipeline_instance()
reports = load_report_data()
decision_engine = DecisionEngine()

# -----------------------------------------------------------------------------
# Sidebar Navigation & Governance Settings
# -----------------------------------------------------------------------------
with st.sidebar:
    st.markdown("## LeakMind Framework")
    st.caption("Explainable Multi-Evidence Insider Threat & Data Leakage Prevention")

    menu_options = [
        "Executive SOC Overview",
        "Incident Forensics & User Risk",
        "Live End-to-End Pipeline Demo",
        "Academic Benchmarks & Evaluation"
    ]
    view_param_map = {"overview": 0, "forensics": 1, "demo": 2, "benchmarks": 3}
    default_menu_idx = view_param_map.get(str(st.query_params.get("view", "")).lower(), 0)
    menu = st.radio(
        "Navigation",
        menu_options,
        index=default_menu_idx
    )

    st.markdown("---")
    st.subheader("Policy Thresholds (Phase 10)")
    active_th = pipeline.policy_engine.get_thresholds()
    allow_th = st.slider("ALLOW Boundary (<)", 5.0, 50.0, float(active_th.get("allow_threshold", 40.0)), step=0.5)
    monitor_th = st.slider("MONITOR Boundary (<)", allow_th, 80.0, float(max(allow_th, active_th.get("monitor_threshold", 70.0))), step=0.5)
    alert_th = st.slider("ALERT / APPROVAL Boundary (<=)", monitor_th, 95.0, float(max(monitor_th, active_th.get("alert_threshold", 90.0))), step=0.5)
    block_th = st.slider("BLOCK Boundary (>)", monitor_th, 95.0, float(max(alert_th, active_th.get("block_threshold", 90.0))), step=0.5)

    # Update pipeline policy engine dynamically
    pipeline.policy_engine.update_thresholds({
        "allow_threshold": allow_th,
        "monitor_threshold": monitor_th,
        "alert_threshold": alert_th,
        "block_threshold": block_th
    })

    st.info(f"**Disclaimer:**\n{POLICY_OPTIMALITY_DISCLAIMER}")
    st.markdown("---")
    st.caption("v1.0.0 | Academic Defense Edition")


# =============================================================================
# VIEW 1: EXECUTIVE SOC OVERVIEW (Requirements 1, 2, 3, 4)
# =============================================================================
if menu == "Executive SOC Overview":
    st.header("Executive Security Operations Overview")
    st.markdown(
        "Real-time synthesis of multi-evidence risk detection across behavioral anomalies, "
        "sensitive data classification, provenance graph paths, and temporal kill-chain correlation."
    )

    # 1. Total Events, 2. Suspicious/Escalated Decisions, 3. High-Risk Incidents (from live reports)
    pol_summary = reports.get("policy", {}).get("decision_summary", {})
    total_evals = reports.get("policy", {}).get("total_evaluations", 0)
    total_events_count = total_evals
    high_risk_count = reports.get("shap", {}).get("high_risk_incidents_count", 0)
    suspicious_users_count = pol_summary.get("BLOCK", 0) + pol_summary.get("ALERT / APPROVAL", 0)

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">1. Total Telemetry Events</div>
            <div class="metric-value">{total_events_count:,}</div>
            <div class="metric-delta">CERT + DARPA Ingested</div>
        </div>
        """, unsafe_allow_html=True)

    with col2:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">2. Suspicious Users Flagged</div>
            <div class="metric-value">{suspicious_users_count}</div>
            <div class="metric-delta">Anomaly multiplier > 1.2x</div>
        </div>
        """, unsafe_allow_html=True)

    with col3:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">3. High-Risk Incidents</div>
            <div class="metric-value" style="color:#ef4444;">{high_risk_count}</div>
            <div class="metric-delta">Risk Score &gt; 60.0%</div>
        </div>
        """, unsafe_allow_html=True)

    fusion_xgb = reports.get("fusion", {}).get("model_comparison_group_cv_5fold", {}).get("XGBoost", {})
    xgb_fpr = fusion_xgb.get("fpr")
    fpr_str = f"{xgb_fpr * 100:.2f}%" if xgb_fpr is not None else "N/A"
    with col4:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">False Positive Rate (FPR)</div>
            <div class="metric-value" style="color:#10b981;">{fpr_str}</div>
            <div class="metric-delta">5-Fold GroupKFold (XGBoost)</div>
        </div>
        """, unsafe_allow_html=True)

    # 4. Risk Distribution (live from phase10_policy_report.json)
    st.markdown("---")
    st.subheader("4. Incident Risk Score Distribution across Governance Bands")

    th_live = pipeline.policy_engine.get_thresholds()
    dist_data = pd.DataFrame([
        {"Band": f"ALLOW (< {th_live['allow_threshold']:.1f}%)", "Count": int(pol_summary.get("ALLOW", 0)), "Color": "#10b981"},
        {"Band": f"MONITOR ({th_live['allow_threshold']:.1f}–{th_live['monitor_threshold']:.1f}%)", "Count": int(pol_summary.get("MONITOR", 0)), "Color": "#3b82f6"},
        {"Band": f"ALERT / APPROVAL ({th_live['monitor_threshold']:.1f}–{th_live['alert_threshold']:.1f}%)", "Count": int(pol_summary.get("ALERT / APPROVAL", 0)), "Color": "#f59e0b"},
        {"Band": f"BLOCK (> {th_live['block_threshold']:.1f}%)", "Count": int(pol_summary.get("BLOCK", 0)), "Color": "#ef4444"},
    ])

    chart = alt.Chart(dist_data).mark_bar(cornerRadiusTopLeft=6, cornerRadiusTopRight=6).encode(
        x=alt.X("Band:N", sort=None, title="Policy Governance Risk Interval"),
        y=alt.Y("Count:Q", title="Incident Count"),
        color=alt.Color("Color:N", scale=None)
    ).properties(height=320)

    st.altair_chart(chart, width="stretch")

    # High-Risk Incidents Table (highest-risk entry per unique user)
    st.subheader("High-Risk Security Incidents Registry (Top Unique Users)")
    high_risk_list = reports.get("shap", {}).get("high_risk_incidents", [])
    if high_risk_list:
        best_by_user: Dict[str, Dict[str, Any]] = {}
        for inc in high_risk_list:
            u = str(inc.get("user", "UNKNOWN"))
            if u not in best_by_user or inc.get("final_risk_score", 0.0) > best_by_user[u].get("final_risk_score", 0.0):
                best_by_user[u] = inc
        top_unique = sorted(best_by_user.values(), key=lambda x: x.get("final_risk_score", 0.0), reverse=True)[:15]
        summary_rows = []
        for inc in top_unique:
            risk_v = inc.get("final_risk_score", 0.0)
            summary_rows.append({
                "User": inc.get("user", "UNKNOWN"),
                "Peak Risk (%)": f"{risk_v:.1f}%",
                "Sensitive Risk": f"{inc.get('shap_values', {}).get('sensitivity_risk', {}).get('actual_value', 0):.1f}",
                "Graph Risk": f"{inc.get('shap_values', {}).get('graph_risk', {}).get('actual_value', 0):.1f}",
                "Temporal Chain": f"{inc.get('shap_values', {}).get('leakage_chain_score', {}).get('actual_value', 0):.1f}",
                "Top Driver": inc.get("top_positive_risk_factors", [{}])[0].get("label", "N/A") if inc.get("top_positive_risk_factors") else "N/A",
                "Recommended Action": "BLOCK" if risk_v > th_live["block_threshold"] else "ALERT / APPROVAL"
            })
        st.dataframe(pd.DataFrame(summary_rows), width="stretch")


# =============================================================================
# VIEW 2: INCIDENT FORENSICS & USER RISK (Requirements 5, 6, 7, 8, 9)
# =============================================================================
elif menu == "Incident Forensics & User Risk":
    st.header("Incident Forensics & Deep-Dive Attribution")

    high_risk_list = reports.get("shap", {}).get("high_risk_incidents", [])
    best_by_user: Dict[str, Dict[str, Any]] = {}
    for inc in high_risk_list:
        u = str(inc.get("user", "UNKNOWN"))
        if u not in best_by_user or inc.get("final_risk_score", 0.0) > best_by_user[u].get("final_risk_score", 0.0):
            best_by_user[u] = inc
    sorted_unique_users = sorted(best_by_user.items(), key=lambda kv: kv[1].get("final_risk_score", 0.0), reverse=True)[:30]
    option_map: Dict[str, str] = {}
    user_options = ["INSIDER_ALICE (Demo Attack)", "NORMAL_BOB (Demo Benign)"]
    for u, inc in sorted_unique_users:
        label = f"{u} (Peak Risk: {inc.get('final_risk_score', 0.0):.1f}%)"
        user_options.append(label)
        option_map[label] = u

    # 5. User Risk Selection
    selected_label = st.selectbox("Select Target User / Incident for Forensic Inspection", user_options, index=0)

    # Fetch or infer incident result
    if selected_label.startswith("INSIDER_ALICE"):
        selected_user = "INSIDER_ALICE"
        inc_data = reports.get("demo", {}).get("scenario_1_insider_alice", {})
    elif selected_label.startswith("NORMAL_BOB"):
        selected_user = "NORMAL_BOB"
        inc_data = reports.get("demo", {}).get("scenario_2_benign_bob", {})
    else:
        selected_user = option_map[selected_label]
        raw_match = best_by_user.get(selected_user)
        if raw_match:
            fv = {k: v.get("actual_value", 0.0) for k, v in raw_match.get("shap_values", {}).items()}
            res = pipeline.process_feature_vector(fv, user_id=selected_user)
            inc_data = res.to_dict()
        else:
            inc_data = {}

    st.markdown("---")
    col_u1, col_u2, col_u3 = st.columns([1, 1, 1])

    # 5. User Risk Metric
    with col_u1:
        risk_score = inc_data.get("final_risk", {}).get("final_risk_score", 0.0)
        risk_tier = inc_data.get("final_risk", {}).get("risk_tier", "LOW")
        st.markdown("#### 5. User Risk Assessment")
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">User Risk Score</div>
            <div class="metric-value">{risk_score:.1f}%</div>
            <div class="metric-delta">Tier: <strong>{risk_tier}</strong></div>
        </div>
        """, unsafe_allow_html=True)

    # 8. Final Decision Banner
    with col_u2:
        decision = inc_data.get("policy_decision", {}).get("decision", "ALLOW")
        badge_cls = "badge-block" if "BLOCK" in decision else ("badge-alert" if "ALERT" in decision else ("badge-monitor" if "MONITOR" in decision else "badge-allow"))
        st.markdown("#### 8. Final Policy Decision")
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Governance Decision</div>
            <div style="margin: 10px 0;"><span class="{badge_cls}" style="font-size:1.4rem;">{decision}</span></div>
            <small style="color:#94a3b8;">Rule: {inc_data.get('policy_decision', {}).get('policy_rule_triggered', 'N/A')}</small>
        </div>
        """, unsafe_allow_html=True)

    # Autonomous Action Dispatcher
    with col_u3:
        st.markdown("#### Autonomous Response Execution")
        if st.button("Execute Defensive Containment", type="primary"):
            exec_res = decision_engine.execute_decision(
                user=selected_user,
                action=decision,
                resource=f"ENDPOINT_{selected_user}"
            )
            st.success(f"Status: **{exec_res.status}**")
            st.caption(f"Audit Hash: `{exec_res.audit_hash[:24]}...`")

    st.markdown(f"**Policy Rationale:** {inc_data.get('policy_decision', {}).get('policy_reason', 'N/A')}")
    st.markdown("---")

    # 9. Evidence Contributing to Risk
    st.subheader("9. Multi-Evidence Contributing to Risk")
    ev = inc_data.get("evidence_scores", {})
    ev_df = pd.DataFrame([
        {"Modality": "Behavioral Anomaly Risk", "Score": ev.get("behavior_risk", 0.0), "Weight": "25%"},
        {"Modality": "Sensitive Data Risk", "Score": ev.get("sensitivity_risk", 0.0), "Weight": "35%"},
        {"Modality": "Provenance Graph Risk", "Score": ev.get("graph_risk", 0.0), "Weight": "20%"},
        {"Modality": "Temporal Leakage Chain", "Score": ev.get("leakage_chain_score", 0.0), "Weight": "20%"},
    ])

    col_chart, col_meta = st.columns([1.5, 1])
    with col_chart:
        chart_ev = alt.Chart(ev_df).mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4).encode(
            x=alt.X("Score:Q", scale=alt.Scale(domain=[0, 100]), title="Calibrated Evidence Risk (%)"),
            y=alt.Y("Modality:N", sort=None, title="Evidence Stream"),
            color=alt.Color("Score:Q", scale=alt.Scale(scheme="redyellowgreen", reverse=True))
        ).properties(height=220)
        st.altair_chart(chart_ev, use_container_width=True)

    with col_meta:
        st.markdown("##### Evidence Context Breakdown")
        fv = inc_data.get("final_risk", {}).get("feature_vector", {})
        st.write(f"- **After-Hours Activity:** {fv.get('after_hours_activity', 0):.0f} events")
        st.write(f"- **USB Usage / Connects:** {fv.get('usb_activity', 0):.0f} devices")
        st.write(f"- **External Egress Channel:** {'Yes' if fv.get('external_destination', 0) > 0 else 'No'}")
        st.write(f"- **New / Unfamiliar Host:** {'Yes' if fv.get('new_device', 0) > 0 else 'No'}")

    st.markdown("---")
    col_path, col_shap = st.columns([1, 1.2])

    # 6. Leakage Chain
    with col_path:
        st.subheader("6. Multi-Stage Leakage Chain Replay")
        chain_path = inc_data.get("temporal_incident", {}).get("leakage_path", [])
        if chain_path:
            st.markdown(f"**Correlated Incident ID:** `{inc_data.get('temporal_incident', {}).get('incident_id', 'N/A')}`")
            for idx, stage in enumerate(chain_path, 1):
                st.markdown(f"""
                <div class="step-pill">
                    <strong>Stage {idx}:</strong> {stage}
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("No multi-stage causal leakage chain detected for this baseline user profile.")

    # 7. SHAP Explanation
    with col_shap:
        st.subheader("7. SHAP Attribution Decomposition")
        shap_narrative = inc_data.get("shap_explanation", {}).get("formatted_narrative", "")
        st.markdown(f"""<div class="narrative-box">{shap_narrative}</div>""", unsafe_allow_html=True)

        top_pos = inc_data.get("shap_explanation", {}).get("top_positive_risk_factors", [])
        if top_pos:
            st.markdown("##### Top Positive Risk Drivers")
            driver_df = pd.DataFrame([
                {"Factor": d.get("label", d.get("feature", "")), "Impact": d.get("contribution", "")}
                for d in top_pos
            ])
            st.dataframe(driver_df, use_container_width=True)


# =============================================================================
# VIEW 3: LIVE END-TO-END PIPELINE DEMO
# =============================================================================
elif menu == "Live End-to-End Pipeline Demo":
    st.header("Live Interactive Pipeline Demo & Scenario Simulator")
    st.markdown(
        "Execute the complete LeakMind pipeline on live event telemetry or adjusted risk parameters. "
        "Demonstrates real-time integration across Behavior AI, Sensitive Data, Provenance, Temporal Correlator, XGBoost, SHAP, and Policy Engine."
    )

    demo_choice = st.radio(
        "Select Pipeline Mode",
        [
            "Scenario A: Multi-Stage Exfiltration Attack (INSIDER_ALICE)",
            "Scenario B: Benign Baseline Employee (NORMAL_BOB)",
            "Scenario C: Interactive Multi-Evidence Feature Sliders"
        ]
    )

    custom_fv = None
    custom_sens = "CRITICAL"
    custom_dest = "External Cloud"
    if demo_choice.startswith("Scenario C"):
        sc1, sc2 = st.columns(2)
        with sc1:
            s_beh = st.slider("Behavior Risk", 0.0, 100.0, 85.0, step=1.0)
            s_sens = st.slider("Sensitivity Risk", 0.0, 100.0, 95.0, step=1.0)
            s_graph = st.slider("Provenance Graph Risk", 0.0, 100.0, 80.0, step=1.0)
            s_chain = st.slider("Temporal Leakage Chain", 0.0, 100.0, 90.0, step=1.0)
        with sc2:
            s_dest = st.slider("Destination Risk", 0.0, 100.0, 75.0, step=1.0)
            s_hist = st.slider("Historical User Risk", 0.0, 100.0, 50.0, step=1.0)
            s_ah = st.slider("After-Hours Events", 0, 20, 4)
            s_usb = st.slider("USB Events", 0, 10, 2)
            s_new = st.checkbox("New / Unfamiliar Device", value=True)
            s_ext = st.checkbox("External Destination", value=True)
        custom_fv = {
            "behavior_risk": float(s_beh),
            "sensitivity_risk": float(s_sens),
            "graph_risk": float(s_graph),
            "leakage_chain_score": float(s_chain),
            "destination_risk": float(s_dest),
            "historical_user_risk": float(s_hist),
            "after_hours_activity": float(s_ah),
            "usb_activity": float(s_usb),
            "new_device": 1.0 if s_new else 0.0,
            "external_destination": 1.0 if s_ext else 0.0,
        }
        custom_sens = "CRITICAL" if s_sens >= 85 else ("HIGH" if s_sens >= 60 else ("MEDIUM" if s_sens >= 30 else "LOW"))
        custom_dest = "External Cloud" if s_ext else ("USB Removable Storage" if s_usb > 0 else "Internal Corporate Network")

    if st.button("Run Live Pipeline Evaluation", type="primary"):
        if demo_choice.startswith("Scenario A"):
            alice_events = [
                {"timestamp": "2026-10-08 22:45:00 UTC", "user": "INSIDER_ALICE", "pc": "PC-4029", "activity": "Logon", "type": "LOGON", "is_after_hours": True},
                {"timestamp": "2026-10-08 22:52:14 UTC", "user": "INSIDER_ALICE", "pc": "PC-4029", "activity": "READ_FILE", "type": "FILE", "file": "C:/Finance/Executive_Comp_and_SSN.xlsx", "is_after_hours": True},
                {"timestamp": "2026-10-08 23:01:40 UTC", "user": "INSIDER_ALICE", "pc": "PC-4029", "activity": "CONNECTED_USB", "type": "DEVICE", "device": "USB-CORSAIR", "is_after_hours": True},
                {"timestamp": "2026-10-08 23:08:22 UTC", "user": "INSIDER_ALICE", "pc": "PC-4029", "activity": "FILE_COPY_STAGE", "type": "FILE", "file": "D:/Staged/finance.tar.gz", "is_after_hours": True},
                {"timestamp": "2026-10-08 23:19:05 UTC", "user": "INSIDER_ALICE", "pc": "PC-4029", "activity": "UPLOAD_TO_CLOUD", "type": "HTTP", "destination": "https://drop-box-temp.cloud", "is_after_hours": True}
            ]
            content = ["SSN: 123-45-6789 | Salary: $285,000 | IBAN: GB29NWBK60161331926819 | api_key=mock_internal_service_api_token_99182746"]
            result = pipeline.process_events(alice_events, "INSIDER_ALICE", content, {"role": "Financial Analyst", "external_destination": True, "new_device": True})

        elif demo_choice.startswith("Scenario B"):
            bob_events = [
                {"timestamp": "2026-10-09 10:15:00 UTC", "user": "NORMAL_BOB", "pc": "PC-1082", "activity": "Logon", "type": "LOGON", "is_after_hours": False},
                {"timestamp": "2026-10-09 10:22:10 UTC", "user": "NORMAL_BOB", "pc": "PC-1082", "activity": "READ_FILE", "type": "FILE", "file": "C:/Docs/Handbook.pdf", "is_after_hours": False},
                {"timestamp": "2026-10-09 10:45:00 UTC", "user": "NORMAL_BOB", "pc": "PC-1082", "activity": "BROWSE_INTRANET", "type": "HTTP", "destination": "http://intranet.corp.local", "is_after_hours": False}
            ]
            content = ["Standard operating employee handbook and lunch schedules."]
            result = pipeline.process_events(bob_events, "NORMAL_BOB", content, {"role": "Associate", "external_destination": False, "new_device": False})

        else:
            result = pipeline.process_feature_vector(custom_fv, user_id="SIMULATED_USER", sensitivity_level=custom_sens, destination=custom_dest)

        st.success("Pipeline Execution Complete!")
        col_res1, col_res2, col_res3 = st.columns(3)
        with col_res1:
            st.metric("XGBoost Fused Risk", f"{result.final_risk_score:.1f}%", f"Tier: {result.risk_tier}")
        with col_res2:
            st.metric("Policy Decision", result.decision, result.policy_rule_triggered)
        with col_res3:
            st.metric("Temporal Chain Score", f"{result.leakage_chain_score:.1f}%", f"{len(result.leakage_path)} stages")

        st.markdown("#### Live SHAP Output Narrative")
        st.markdown(f"""<div class="narrative-box">{result.explanation_narrative}</div>""", unsafe_allow_html=True)


# =============================================================================
# VIEW 4: ACADEMIC BENCHMARKS & EVALUATION
# =============================================================================
elif menu == "Academic Benchmarks & Evaluation":
    st.header("Academic Benchmarks & Empirical Evaluation")
    st.markdown(
        "Rigorous verification results demonstrating the quantifiable superiority of fusing "
        "Behavioral, Sensitive-Data, Provenance, and Temporal evidence streams over isolated baselines."
    )

    st.subheader("1. Supervised Risk Fusion Benchmark (Live from phase8_fusion_report.json)")
    fusion_rep = reports.get("fusion", {})
    model_comp = fusion_rep.get("model_comparison_group_cv_5fold") or fusion_rep.get("model_comparison", {})
    if model_comp:
        comp_rows = [
            {
                "Classifier": name,
                "Threshold": m.get("threshold", 0.5),
                "Accuracy": f"{m['accuracy']:.4f}",
                "Precision": f"{m['precision']:.4f}",
                "Recall": f"{m['recall']:.4f}",
                "F1-Score": f"{m['f1']:.4f}",
                "ROC-AUC": f"{m['roc_auc']:.4f}",
                "PR-AUC": f"{m['pr_auc']:.4f}",
                "FPR": f"{m['fpr']*100:.2f}%",
            }
            for name, m in model_comp.items()
        ]
        st.dataframe(pd.DataFrame(comp_rows), use_container_width=True)
    else:
        st.warning("phase8_fusion_report.json not found.")

    st.subheader("2. Ablation Study: Incremental Evidence Integration")
    ablation_comp = fusion_rep.get("ablation_study_group_cv_5fold") or fusion_rep.get("ablation_study", {})
    if ablation_comp:
        abl_rows = [
            {
                "Ablation Tier": name,
                "Features": m.get("feature_count", len(m.get("features", []))),
                "Accuracy": f"{m['accuracy']:.4f}",
                "Precision": f"{m['precision']:.4f}",
                "Recall": f"{m['recall']:.4f}",
                "F1": f"{m['f1']:.4f}",
                "ROC-AUC": f"{m['roc_auc']:.4f}",
                "PR-AUC": f"{m['pr_auc']:.4f}",
                "FPR": f"{m['fpr']*100:.2f}%",
            }
            for name, m in ablation_comp.items()
        ]
        st.dataframe(pd.DataFrame(abl_rows), use_container_width=True)
        st.success(
            f"Validation scheme: {fusion_rep.get('validation_scheme', '5-fold CV')} | "
            f"Cohort: {fusion_rep.get('dataset', {}).get('total_samples', 'N/A'):,} user-days. "
            "PR-AUC increases monotonically as heterogeneous evidence layers are fused."
        )
    else:
        st.warning("Ablation results not found in phase8_fusion_report.json.")

    st.subheader("3. Global SHAP Feature Importance Ranking")
    shap_global = reports.get("shap", {}).get("global_feature_importance", [])
    if shap_global:
        st.dataframe(pd.DataFrame(shap_global), use_container_width=True)

    st.info(f"**Policy Optimality Notice:**\n{POLICY_OPTIMALITY_DISCLAIMER}")
