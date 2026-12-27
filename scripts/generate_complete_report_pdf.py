"""
Build LeakMind_Complete_Report.pdf with ReportLab:
Detailed explanation of what LeakMind is, how it works, datasets,
verified CERT r4.2 + ai4privacy evaluation, uniqueness, usage guide,
and embedded screenshots/figures from reports/screenshots/.
"""
import json
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    Image as RLImage, PageBreak, HRFlowable, KeepTogether
)
from PIL import Image as PILImage

ROOT = Path(__file__).resolve().parent.parent
SHOT_DIR = ROOT / "reports" / "screenshots"
PDF_PATH = ROOT / "reports" / "LeakMind_Complete_Report.pdf"

DARK_NAVY = colors.HexColor("#0f172a")
INDIGO = colors.HexColor("#3730a3")
SLATE = colors.HexColor("#334155")
LIGHT_BG = colors.HexColor("#f1f5f9")
BORDER = colors.HexColor("#cbd5e1")
EMERALD = colors.HexColor("#047857")
RED = colors.HexColor("#b91c1c")
MUTED = colors.HexColor("#64748b")


def scaled_image(img_path: Path, max_w: float, max_h: float) -> RLImage:
    with PILImage.open(img_path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    return RLImage(str(img_path), width=iw * ratio, height=ih * ratio)


def make_table(rows, col_widths, header_bg=DARK_NAVY, font_size=8.0, bold_last_row=False):
    hdr_style = ParagraphStyle("TH", fontName="Helvetica-Bold", fontSize=font_size, leading=font_size + 2.5, textColor=colors.white)
    cell_style = ParagraphStyle("TD", fontName="Helvetica", fontSize=font_size, leading=font_size + 2.5, textColor=SLATE)
    bold_style = ParagraphStyle("TDB", fontName="Helvetica-Bold", fontSize=font_size, leading=font_size + 2.5, textColor=DARK_NAVY)
    wrapped = []
    for r_idx, row in enumerate(rows):
        new_row = []
        for cell in row:
            txt = str(cell).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br/>")
            st_use = hdr_style if r_idx == 0 else (bold_style if (bold_last_row and r_idx == len(rows) - 1) else cell_style)
            new_row.append(Paragraph(txt, st_use))
        wrapped.append(new_row)
    t = Table(wrapped, colWidths=col_widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
    ]
    if bold_last_row:
        style.append(("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#e0e7ff")))
    t.setStyle(TableStyle(style))
    return t


def build_pdf():
    p4 = json.loads((ROOT / "reports" / "phase4_comparison_report.json").read_text(encoding="utf-8"))["benchmarks"]["r42_user_disjoint"]
    p5 = json.loads((ROOT / "reports" / "sensitivity_evaluation_report.json").read_text(encoding="utf-8"))
    p6 = json.loads((ROOT / "reports" / "provenance_graph_report.json").read_text(encoding="utf-8"))
    p7 = json.loads((ROOT / "reports" / "temporal_correlation_report.json").read_text(encoding="utf-8"))
    p8 = json.loads((ROOT / "reports" / "phase8_fusion_report.json").read_text(encoding="utf-8"))
    p10 = json.loads((ROOT / "reports" / "phase10_policy_report.json").read_text(encoding="utf-8"))
    shap = json.loads((ROOT / "saved_models" / "risk" / "shap_summary.json").read_text(encoding="utf-8"))
    demo = json.loads((ROOT / "reports" / "end_to_end_demo_report.json").read_text(encoding="utf-8"))

    styles = getSampleStyleSheet()
    s_title = ParagraphStyle("CoverTitle", parent=styles["Title"], fontSize=24, leading=30, textColor=DARK_NAVY, spaceAfter=8, alignment=TA_LEFT)
    s_sub = ParagraphStyle("CoverSub", parent=styles["Normal"], fontSize=11.5, leading=16, textColor=INDIGO, spaceAfter=14)
    s_h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=14.0, leading=17.5, textColor=DARK_NAVY, spaceBefore=9, spaceAfter=4, borderWidth=0)
    s_h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=10.5, leading=13.5, textColor=INDIGO, spaceBefore=6, spaceAfter=3)
    s_body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=8.8, leading=12.2, textColor=SLATE, spaceAfter=4, alignment=TA_JUSTIFY)
    s_bullet = ParagraphStyle("Bul", parent=s_body, leftIndent=13, bulletIndent=4, spaceAfter=2, alignment=TA_LEFT)
    s_cap = ParagraphStyle("Cap", parent=styles["Normal"], fontSize=8.0, leading=11, textColor=MUTED, alignment=TA_CENTER, spaceBefore=3, spaceAfter=10)
    s_callout = ParagraphStyle("Callout", parent=s_body, backColor=colors.HexColor("#eef2ff"), borderColor=INDIGO, borderWidth=0.8, borderPadding=7, spaceBefore=6, spaceAfter=8, alignment=TA_LEFT)
    s_code = ParagraphStyle("Code", parent=styles["Normal"], fontName="Courier", fontSize=7.6, leading=10.5, textColor=colors.HexColor("#0f172a"), backColor=LIGHT_BG, borderPadding=6, spaceBefore=8, spaceAfter=10)

    story = []
    content_w = A4[0] - 1.1 * inch

    # ------------------ COVER PAGE ------------------
    story.append(Spacer(1, 0.7 * inch))
    banner = Table([[Paragraph("<b>LEAKMIND FRAMEWORK  |  COMPLETE PROJECT REPORT</b>", ParagraphStyle("B", fontSize=9.5, textColor=colors.white))]], colWidths=[content_w])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), INDIGO), ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7), ("LEFTPADDING", (0, 0), (-1, -1), 10)]))
    story.append(banner)
    story.append(Spacer(1, 0.25 * inch))
    story.append(Paragraph("LeakMind: An Explainable Multi-Evidence Framework for Data-Leakage Detection and Policy-Aware Response", s_title))
    story.append(Paragraph("Full Architecture, Methodology, Empirical Benchmarks, Dashboard Outputs & Verification Screenshots", s_sub))
    story.append(HRFlowable(width="100%", thickness=1.5, color=BORDER, spaceAfter=16))

    meta_rows = [
        ["Project Repository", "https://github.com/akshad-n/Leakmind (Branch: main)"],
        ["Version / Scope", "v1.0.0 — Phases 0 through 11 Complete (End-to-End Integration)"],
        ["Primary Evaluation Dataset", "CMU CERT Insider Threat r4.2 (15,004 user-days, 994 users, 10:1 imbalanced)"],
        ["Sensitive Data Corpus", "ai4privacy/pii-masking-300k + sensitive_data.csv (10,000 balanced rows)"],
        ["Provenance Sample", "Curated 29-event (5-user) DARPA-TC-formatted fixture (not full DARPA corpus)"],
        ["Validation Scheme", "Strict User-Disjoint 5-Fold GroupKFold (Zero Target Leakage)"],
        ["Headline Fusion Result", "XGBoost: PR-AUC 0.6816 (+0.1544 vs. Behavior-only) | FP -48.6% (1,429 -> 735)"],
        ["Report Date", "December 27, 2026"],
    ]
    story.append(make_table([["Property", "Value"]] + meta_rows, [1.9 * inch, content_w - 1.9 * inch], font_size=8.6))
    story.append(Spacer(1, 0.35 * inch))

    kpi_rows = [[
        Paragraph("<b>15,004</b><br/><font size='7.5' color='#cbd5e1'>CERT r4.2 User-Days</font>", ParagraphStyle("K", alignment=TA_CENTER, textColor=colors.white, fontSize=14, leading=16)),
        Paragraph("<b>0.6816</b><br/><font size='7.5' color='#cbd5e1'>XGBoost PR-AUC</font>", ParagraphStyle("K", alignment=TA_CENTER, textColor=colors.white, fontSize=14, leading=16)),
        Paragraph("<b>-48.6%</b><br/><font size='7.5' color='#cbd5e1'>False Positives Cut</font>", ParagraphStyle("K", alignment=TA_CENTER, textColor=colors.white, fontSize=14, leading=16)),
        Paragraph("<b>5.39%</b><br/><font size='7.5' color='#cbd5e1'>Final FPR (GroupKFold)</font>", ParagraphStyle("K", alignment=TA_CENTER, textColor=colors.white, fontSize=14, leading=16)),
    ]]
    kpi_tbl = Table(kpi_rows, colWidths=[content_w / 4] * 4)
    kpi_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), DARK_NAVY),
        ("BOX", (0, 0), (-1, -1), 1, INDIGO),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, SLATE),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))
    story.append(kpi_tbl)
    story.append(Spacer(1, 0.35 * inch))

    story.append(Paragraph("<b>Executive Takeaway</b>", s_h2))
    story.append(Paragraph(
        "In simple terms, LeakMind acts as an intelligent security guard for enterprise data. Instead of relying on a single alarm "
        "(which creates too many false positives) or rigid keyword rules (which miss sneaky multi-step leaks), LeakMind fuses "
        "<b>four independent security clues</b> — user behavior, file/text sensitivity, provenance graph paths, and temporal attack sequences — "
        "into one calibrated 0–100% risk score via XGBoost, explains every decision using SHAP, and enforces policy actions "
        "(ALLOW, MONITOR, ALERT / APPROVAL, BLOCK).",
        s_body
    ))
    story.append(Paragraph(
        "<b>Honest Research Positioning:</b> LeakMind does <i>not</i> claim to invent Isolation Forest, XGBoost, SHAP, or Knowledge Graphs. "
        "Its contribution is integrating all four heterogeneous evidence modalities into a lightweight, transparent, non-GNN, end-to-end "
        "framework with leak-free user-disjoint ablation and automated policy execution.",
        s_callout
    ))
    story.append(PageBreak())

    # ------------------ SECTION 1: PROBLEM & UNIQUENESS ------------------
    story.append(Paragraph("1. Project Overview, Problem Statement & Uniqueness", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))
    story.append(Paragraph(
        "Modern insider threats and data leaks rarely happen in a single action. An employee might log in after hours, open a sensitive "
        "compensation spreadsheet, plug in a removable USB drive, copy or stage an archive, and upload it to an external cloud site. "
        "Isolated security tools see only fragments: a normal keyword rule ignores context, while an anomaly detector flags busy "
        "legitimate staff along with attackers.",
        s_body
    ))
    story.append(Paragraph("<b>Core Research Question:</b> <i>\"Does combining behavioral, sensitive-data, provenance, and temporal evidence "
                           "improve detection and explanation of multi-stage data-leakage incidents compared with isolated approaches?\"</i>", s_callout))

    story.append(Paragraph("What Makes LeakMind Unique", s_h2))
    for b in [
        "<b>Four Clues Fused Together:</b> Combines behavior, sensitive content, provenance graph paths, and temporal kill-chain sequences rather than a single detector, cutting false positives by 48.6% (1,429 -> 735).",
        "<b>Transparent, Non-GNN Explainability:</b> Produces both the human-readable attack trail (READ_FILE -> CONNECTED_USB -> FILE_COPY_STAGE -> UPLOAD_TO_CLOUD) and exact SHAP feature attributions.",
        "<b>Actionable Policy Engine:</b> Moves beyond 0/1 classification into configurable ALLOW / MONITOR / ALERT / BLOCK governance decisions with deterministic safety overrides for verified secret egress.",
        "<b>Leak-Free Evaluation:</b> Strict user-disjoint 5-fold GroupKFold (same user never appears in both train and test), explicit caveat tracking, and full error auditing in validation_errors.csv.",
        "<b>Zero-Retraining Portability:</b> Heavy training runs in Google Colab; compact saved_models/ artifacts load locally or in the cloud with graceful NetworkX fallback (no mandatory Neo4j server).",
    ]:
        story.append(Paragraph("• " + b, s_bullet))

    # ------------------ SECTION 2: HOW IT WORKS ------------------
    story.append(Paragraph("2. How LeakMind Works (End-to-End Pipeline)", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))
    story.append(Paragraph(
        "Every raw telemetry batch passes sequentially through 10 operational stages orchestrated by <b>src/pipeline.py (LeakMindPipeline)</b> "
        "with zero retraining at inference time:",
        s_body
    ))

    pipe_rows = [
        ["Stage", "Module / Engine", "Input -> Output", "Key Mechanism"],
        ["1", "Ingestion & Preprocessing", "Raw CSV/JSON logs -> Aligned events", "Sessionization, after-hours flags, key normalization"],
        ["2", "Behavior AI (Phase 4)", "15 telemetry features -> behavior_risk (0–100)", "Isolation Forest (200 trees) + context scaling"],
        ["3", "Sensitive Data AI (Phase 5)", "Text / filename -> sensitivity_risk + tier", "Hybrid regex (Luhn/SSN/IBAN/keys) + TF-IDF LogReg"],
        ["4", "Provenance Graph (Phase 6)", "System entities -> graph_risk + attack paths", "NetworkX (or Neo4j) multi-hop causal traversal"],
        ["5", "Temporal Correlator (Phase 7)", "Time-ordered events -> leakage_chain_score", "Deterministic state-machine kill-chain matcher"],
        ["6", "Risk Fusion (Phase 8)", "10-feature vector -> final_risk (0–100%)", "XGBoost (calibrated probability, thr=0.27)"],
        ["7", "SHAP Explainer (Phase 9)", "XGBoost + vector -> positive/negative drivers", "TreeSHAP exact log-odds attribution (base -2.3026)"],
        ["8", "Policy Engine (Phase 10)", "Risk + sensitivity + destination -> Action", "ALLOW / MONITOR / ALERT / BLOCK + overrides"],
        ["9", "Containment & Audit (Phase 11)", "Decision -> Logged status & audit hash", "RBAC, anonymizer, tamper-evident audit chain"],
    ]
    story.append(make_table(pipe_rows, [0.50 * inch, 1.65 * inch, 2.15 * inch, content_w - 4.30 * inch], font_size=7.4))
    story.append(Spacer(1, 0.08 * inch))

    # ------------------ SECTION 3: DATASETS & CAVEATS ------------------
    story.append(Paragraph("3. Datasets Used & Honest Caveats", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))
    ds_rows = [
        ["Dataset", "Role", "Volume", "Caveat / Scope Note"],
        ["CMU CERT r4.2\n(+ answer keys)", "Phase 4 Behavior, Phase 7 Temporal,\nPhase 8 Fusion, Phase 9–10 SHAP/Policy", "15,004 user-days (994 users)\n13,640 normal / 1,364 insider", "Unified cohort with logon, device, file,\nemail, http; 10:1 imbalanced; 70 insiders."],
        ["ai4privacy/pii-masking-300k\n+ sensitive_data.csv", "Phase 5 Sensitive Data AI\n(5-fold Stratified CV)", "10,000 balanced English rows\n(2,500 per tier)", "Strict regex-free ML thresholds prevent\nfalse HIGH alerts on benign handbooks."],
        ["data/raw/darpa/\ndarpa_tc_events.csv", "Phase 6 standalone Provenance\nGraph functional validation", "29 events, 5 users,\n31 nodes, 29 edges", "Curated DARPA-TC-formatted sample;\nNOT the full DARPA TC corpus."],
        ["Synthetic Demo &\nEdge Cases", "demo_leakage_scenario.py,\npolicy override verification", "INSIDER_ALICE, NORMAL_BOB,\n6 edge-case scenarios", "Deterministic regression tests for full\n4-stage exfil, RSA key cloud & USB payroll."],
    ]
    story.append(make_table(ds_rows, [1.58 * inch, 1.78 * inch, 1.62 * inch, content_w - 4.98 * inch], font_size=7.3))

    story.append(PageBreak())
    story.append(Paragraph("4. Live Dashboard Output Screenshots", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=5))
    story.append(Paragraph(
        "The interactive Streamlit SOC dashboard (<b>dashboard/app.py</b>) exposes four clean, emoji-free views: "
        "Executive SOC Overview, Incident Forensics & User Risk, Live End-to-End Pipeline Demo, and Academic Benchmarks & Evaluation. "
        "Figures 1 and 2 are real headless Chrome captures of the live running application on localhost:8501.",
        s_body
    ))
    # Figure 1
    story.append(Paragraph("Figure 1 — Executive SOC Overview (Live Streamlit Dashboard)", s_h2))
    story.append(scaled_image(SHOT_DIR / "01_soc_overview.png", content_w, 3.85 * inch))
    story.append(Paragraph("Live capture of http://localhost:8501 showing 15,004 evaluated CERT r4.2 user-days, 1,803 escalated (ALERT+BLOCK), "
                           "751 high-risk incidents (>60%), 5.39% XGBoost FPR, governance-band bar chart, and deduplicated top-risk user registry.", s_cap))

    # Figure 2
    story.append(Paragraph("Figure 2 — Incident Forensics & Deep-Dive Attribution (INSIDER_ALICE)", s_h2))
    story.append(scaled_image(SHOT_DIR / "02_incident_forensics.png", content_w, 3.95 * inch))
    story.append(Paragraph("Live capture of ?view=forensics showing INSIDER_ALICE scored at 77.6% (BLOCK, RULE_CRITICAL_EGRESS_BLOCK), "
                           "calibrated evidence breakdown across all 4 modalities, 4-stage kill-chain replay, and SHAP attribution box.", s_cap))

    # ------------------ SECTION 5: BENCHMARKS & ABLATION ------------------
    story.append(PageBreak())
    story.append(Paragraph("5. Empirical Evaluation & Ablation Results", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=6))

    story.append(Paragraph("5.1 Phase 8 — Model Comparison (5-Fold User-Disjoint GroupKFold, N = 15,004)", s_h2))
    m_rows = [["Classifier", "Opt. Thr", "Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC", "PR-AUC", "FPR (FP)"]]
    for name, m in p8["model_comparison_group_cv_5fold"].items():
        m_rows.append([
            name, f"{m['threshold']:.2f}", f"{m['accuracy']:.4f}", f"{m['precision']:.4f}",
            f"{m['recall']:.4f}", f"{m['f1']:.4f}", f"{m['roc_auc']:.4f}", f"{m['pr_auc']:.4f}",
            f"{m['fpr']*100:.2f}% ({m['confusion_matrix']['fp']:,})"
        ])
    story.append(make_table(m_rows, [1.22*inch, 0.56*inch, 0.65*inch, 0.65*inch, 0.55*inch, 0.62*inch, 0.74*inch, 0.62*inch, content_w - 5.61*inch], font_size=7.6, bold_last_row=True))

    story.append(Paragraph("5.2 Phase 8 — Incremental Evidence Ablation Study", s_h2))
    a_rows = [["Ablation Level", "Feats", "Accuracy", "Precision", "Recall", "F1-Score", "PR-AUC", "FPR (FP)"]]
    for name, m in p8["ablation_study_group_cv_5fold"].items():
        a_rows.append([
            name, str(m["feature_count"]), f"{m['accuracy']:.4f}", f"{m['precision']:.4f}",
            f"{m['recall']:.4f}", f"{m['f1']:.4f}", f"{m['pr_auc']:.4f}",
            f"{m['fpr']*100:.2f}% ({m['confusion_matrix']['fp']:,})"
        ])
    story.append(make_table(a_rows, [2.15*inch, 0.45*inch, 0.66*inch, 0.66*inch, 0.58*inch, 0.64*inch, 0.62*inch, content_w - 5.76*inch], font_size=7.5, bold_last_row=True))
    story.append(Spacer(1, 0.06 * inch))
    story.append(scaled_image(SHOT_DIR / "05_phase8_benchmark_ablation.png", content_w, 2.35 * inch))
    story.append(Paragraph("Figure 3 — Model comparison (left) and monotonic ablation proof (right): PR-AUC rises from 0.527 to 0.682 (+0.1544) "
                           "while false positives drop from 1,429 to 735 (-48.6%).", s_cap))

    story.append(Paragraph("5.3 Phase 4, Phase 9 (SHAP) & Phase 10 (Policy Engine)", s_h2))
    story.append(Paragraph(
        f"• <b>Behavior AI (Phase 4, user-disjoint test N=3,804):</b> Baseline IF achieved F1 {p4['baseline_if']['f1']:.4f}, "
        f"Recall {p4['baseline_if']['recall']:.4f}, PR-AUC {p4['baseline_if']['pr_auc']:.4f} (FPR {p4['baseline_if']['false_positive_rate']*100:.2f}%). "
        f"Context-Aware Behavior boosted Recall to <b>{p4['context_aware']['recall']:.4f}</b>, F1 to <b>{p4['context_aware']['f1']:.4f}</b>, "
        f"and PR-AUC to <b>{p4['context_aware']['pr_auc']:.4f}</b> (FPR {p4['context_aware']['false_positive_rate']*100:.2f}%).",
        s_bullet
    ))
    ds10 = p10["decision_summary"]
    story.append(Paragraph(
        f"• <b>Policy Engine (Phase 10, 15,004 evaluations, thresholds 17.6 / 27.0 / 74.2):</b> "
        f"ALLOW = <b>{ds10['ALLOW']:,}</b>, MONITOR = <b>{ds10['MONITOR']:,}</b>, "
        f"ALERT / APPROVAL = <b>{ds10['ALERT / APPROVAL']:,}</b>, BLOCK = <b>{ds10['BLOCK']:,}</b> "
        "(286 high-risk, 178 after-hours USB, 13 critical egress).",
        s_bullet
    ))
    story.append(Spacer(1, 0.04 * inch))
    story.append(scaled_image(SHOT_DIR / "06_shap_phase4_policy.png", content_w, 2.15 * inch))
    story.append(Paragraph("Figure 4 — Global SHAP importance (usb_activity 39.65%, historical_user_risk 22.74%, behavior_risk 15.03%), "
                           "Phase 4 Behavior AI comparison, and Phase 10 governance band counts.", s_cap))

    # ------------------ SECTION 6: PHASES 5, 6, 7 & GRAPH ------------------
    story.append(PageBreak())
    story.append(Paragraph("6. Sensitive Data, Provenance Graph & Temporal Chain Outputs", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        f"• <b>Phase 5 Sensitive Data AI (10,000 balanced rows, 5-fold OOF):</b> Rule-only Acc {p5['rule_engine']['accuracy']*100:.2f}% / "
        f"Weighted F1 {p5['rule_engine']['weighted_f1']:.4f} -> Hybrid Acc <b>{p5['hybrid_engine']['accuracy']*100:.2f}%</b> / "
        f"Weighted F1 <b>{p5['hybrid_engine']['weighted_f1']:.4f}</b> (CRITICAL precision <b>{p5['hybrid_engine']['detailed_metrics']['CRITICAL']['precision']:.4f}</b>).",
        s_bullet
    ))
    story.append(Paragraph(
        f"• <b>Phase 7 Temporal Correlator (15,004 CERT r4.2 user-days):</b> Precision <b>{p7['empirical_metrics']['incident_precision']:.4f}</b>, "
        f"Recall {p7['empirical_metrics']['incident_recall']:.4f}, Acc {p7['empirical_metrics']['accuracy']:.4f}, "
        f"99 false alerts. Trigger rate by scenario: normal <b>{p7['trigger_rate_by_scenario']['normal']*100:.2f}%</b>, "
        f"r4.2-1 <b>{p7['trigger_rate_by_scenario']['r4.2-1']*100:.2f}%</b>, r4.2-3 {p7['trigger_rate_by_scenario']['r4.2-3']*100:.2f}%, "
        f"r4.2-2 {p7['trigger_rate_by_scenario']['r4.2-2']*100:.2f}%.",
        s_bullet
    ))
    story.append(Spacer(1, 0.05 * inch))
    story.append(scaled_image(SHOT_DIR / "07_phase5_phase6_phase7.png", content_w, 2.55 * inch))
    story.append(Paragraph("Figure 5 — Phase 5 Sensitive Data OOF scores, Phase 6 user graph risks (curated 29-event sample), "
                           "and Phase 7 kill-chain trigger rates across CERT r4.2 scenarios.", s_cap))

    story.append(Paragraph("6.1 Reconstructed Provenance Attack Graph (eve_insider)", s_h2))
    story.append(scaled_image(SHOT_DIR / "08_provenance_graph_eve.png", content_w, 3.35 * inch))
    story.append(Paragraph("Figure 6 — Actual multi-hop provenance graph for eve_insider from data/raw/darpa/darpa_tc_events.csv "
                           "(dual exfiltration to Kingston USB + Dropbox Cloud + external IP 162.125.64.1; Graph Risk = 100.0% / CRITICAL).", s_cap))

    # ------------------ SECTION 7: CLI TERMINAL SCREENSHOTS ------------------
    story.append(PageBreak())
    story.append(Paragraph("7. Live End-to-End CLI Demonstration & Verification Captures", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=6))
    story.append(Paragraph("Figure 7 — Real Terminal Output: demo_leakage_scenario.py (INSIDER_ALICE vs. NORMAL_BOB)", s_h2))
    story.append(scaled_image(SHOT_DIR / "09_cli_demo_output.png", content_w, 4.15 * inch))
    story.append(Paragraph("Freshly captured execution tracing all 9 pipeline stages: INSIDER_ALICE triggers 8 sensitivity markers, "
                           "4-stage kill chain (90.0%), 77.6% final risk -> BLOCK; NORMAL_BOB scores 4.1% -> ALLOW.", s_cap))

    story.append(Paragraph("Figure 8 — Real Terminal Output: Policy Suite & Architecture Integration Tests", s_h2))
    story.append(scaled_image(SHOT_DIR / "10_cli_verification_tests.png", content_w, 3.85 * inch))
    story.append(Paragraph("All 7/7 Policy Engine verification checks (evaluate_policy.py --test) and all 5/5 Architecture Integration "
                           "modules (scripts/test_pipeline.py) passed cleanly.", s_cap))

    # ------------------ SECTION 8: HOW TO RUN & DEPLOY ------------------
    story.append(PageBreak())
    story.append(Paragraph("8. How to Run, Deploy & Reproduce", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8))
    story.append(Paragraph("8.1 Running on Any Device (Zero Retraining)", s_h2))
    story.append(Paragraph(
        "git clone https://github.com/akshad-n/Leakmind.git<br/>"
        "cd Leakmind<br/>"
        "python -m venv .venv<br/>"
        ".venv\\Scripts\\activate    # macOS/Linux: source .venv/bin/activate<br/>"
        "pip install -r requirements.txt<br/>"
        "streamlit run dashboard/app.py    # Opens http://localhost:8501",
        s_code
    ))
    story.append(Paragraph("8.2 Optional Verification Commands", s_h2))
    story.append(Paragraph(
        "python demo_leakage_scenario.py      # Runs INSIDER_ALICE vs NORMAL_BOB trace<br/>"
        "python evaluate_policy.py --test     # Runs 7/7 Phase 10 policy checks<br/>"
        "python scripts/test_pipeline.py      # Runs 5/5 architecture layer checks",
        s_code
    ))
    story.append(Paragraph("8.3 Streamlit Community Cloud Deployment", s_h2))
    story.append(Paragraph(
        "requirements.txt pins <b>scikit-learn==1.6.1</b> and <b>numpy&gt;=1.24.0,&lt;3.0.0</b> to match the Colab-serialized "
        "saved_models/*.joblib artifacts (commit <b>9c54936</b>). On https://share.streamlit.io, deploy <b>akshad-n/Leakmind</b>, "
        "branch <b>main</b>, main file <b>dashboard/app.py</b>, and select <b>Python 3.12</b> (not 3.14) under Advanced settings.",
        s_body
    ))

    story.append(Paragraph("8.4 Key Findings, Limitations & Future Work", s_h2))
    for item in [
        "<b>Validation Errors Audited:</b> 1,153 total errors in data/processed/validation_errors.csv (735 FP across 178 users; 418 FN across 60 users: 325 r4.2-2, 86 r4.2-1, 7 r4.2-3).",
        "<b>Scenario r4.2-2 Recall Gap:</b> Slow job-exit insiders generate low temporal chain trigger rates (2.19%), motivating multi-day rolling sequence windows in future work.",
        "<b>Full DARPA TC Integration:</b> Phase 6 currently evaluates a curated 29-event sample; ingesting full DARPA Transparent Computing logs with persistent Neo4j is the primary scale-up path.",
        "<b>Cross-Version Model Portability:</b> Pinning scikit-learn==1.6.1 prevents pickle Tree.__cinit__ crashes across Python runtimes; migrating to ONNX would remove pickle coupling entirely.",
    ]:
        story.append(Paragraph("• " + item, s_bullet))

    story.append(Spacer(1, 0.2 * inch))
    story.append(Paragraph("<b>Quick Viva / Presentation Summary</b>", s_h2))
    story.append(Paragraph(
        "<i>\"Existing tools either detect anomalies with lots of false alarms or block keywords without context. LeakMind is unique "
        "because it fuses four different security clues — behavior, content sensitivity, provenance paths, and temporal timelines — "
        "reconstructs the attack chain, explains every score with SHAP, and triggers a policy action, cutting false alarms by 48.6% "
        "(1,429 to 735) on 15,004 real CERT r4.2 user-days.\"</i>",
        s_callout
    ))

    doc = SimpleDocTemplate(
        str(PDF_PATH),
        pagesize=A4,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.5 * inch,
        bottomMargin=0.5 * inch,
        title="LeakMind Complete Project Report",
        author="LeakMind Project",
    )
    doc.build(story)
    print(f"Built PDF: {PDF_PATH} ({PDF_PATH.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    build_pdf()
