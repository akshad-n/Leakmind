"""
LeakMind: Generates reports/ppt_points.pdf and reports/ppt _points.pdf
Contains strictly the 'PAC Presentation Slide-by-Slide Outline' from the conversation.
"""

import os
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether,
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))

        # Header (Pages 2+)
        if self._pageNumber > 1:
            self.drawString(54, letter[1] - 36, "PAC Presentation Slide-by-Slide Outline")
            self.drawRightString(letter[0] - 54, letter[1] - 36, "LeakMind Project Review")
            self.setStrokeColor(colors.HexColor("#CBD5E1"))
            self.setLineWidth(0.5)
            self.line(54, letter[1] - 40, letter[0] - 54, letter[1] - 40)

        # Footer (All pages)
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        self.line(54, 40, letter[0] - 54, 40)

        self.drawString(54, 28, "LeakMind — PAC Presentation Slide-by-Slide Outline")
        page_str = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(letter[0] - 54, 28, page_str)
        self.restoreState()


def build_outline_pdf(output_pdf_path: str):
    doc = SimpleDocTemplate(
        output_pdf_path,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=48,
        bottomMargin=48
    )

    C_NAVY = colors.HexColor("#1E3A8A")
    C_SLATE = colors.HexColor("#0F172A")
    C_TEXT = colors.HexColor("#1E293B")
    C_MUTED = colors.HexColor("#475569")
    C_ACCENT = colors.HexColor("#0284C7")
    C_BG = colors.HexColor("#F8FAFC")
    C_LINE = colors.HexColor("#E2E8F0")

    main_title_style = ParagraphStyle(
        'MainTitle',
        fontName='Helvetica-Bold',
        fontSize=18,
        leading=22,
        textColor=C_NAVY,
        spaceAfter=3
    )

    slide_header_style = ParagraphStyle(
        'SlideHeader',
        fontName='Helvetica-Bold',
        fontSize=10.5,
        leading=13,
        textColor=colors.white,
    )

    sub_header_style = ParagraphStyle(
        'SubHeader',
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=C_NAVY,
        spaceBefore=3,
        spaceAfter=2,
        keepWithNext=True
    )

    bullet_style = ParagraphStyle(
        'Bullet',
        fontName='Helvetica',
        fontSize=8,
        leading=11,
        textColor=C_TEXT,
        leftIndent=12,
        firstLineIndent=-8,
        spaceAfter=2
    )

    sub_bullet_style = ParagraphStyle(
        'SubBullet',
        fontName='Helvetica',
        fontSize=8,
        leading=11,
        textColor=C_TEXT,
        leftIndent=24,
        firstLineIndent=-8,
        spaceAfter=1.5
    )

    th_style = ParagraphStyle(
        'TH',
        fontName='Helvetica-Bold',
        fontSize=7.5,
        leading=9,
        textColor=colors.white
    )

    tc_style = ParagraphStyle(
        'TC',
        fontName='Helvetica',
        fontSize=7,
        leading=8.5,
        textColor=C_TEXT
    )

    tc_bold = ParagraphStyle(
        'TCB',
        fontName='Helvetica-Bold',
        fontSize=7,
        leading=8.5,
        textColor=C_TEXT
    )

    story = []

    # Document Title
    story.append(Paragraph("PAC Presentation Slide-by-Slide Outline", main_title_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=C_ACCENT, spaceBefore=2, spaceAfter=8))

    def make_slide(title_text: str, content_flowables: list) -> Table:
        hdr = Table([[Paragraph(f"<b>{title_text.upper()}</b>", slide_header_style)]], colWidths=[504])
        hdr.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), C_NAVY),
            ('PADDING', (0, 0), (-1, -1), 4),
        ]))

        bdy = Table([[content_flowables]], colWidths=[504])
        bdy.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), C_BG),
            ('BOX', (0, 0), (-1, -1), 0.5, C_LINE),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))

        wrapper = Table([[hdr], [bdy]], colWidths=[504])
        wrapper.setStyle(TableStyle([
            ('PADDING', (0, 0), (-1, -1), 0),
        ]))
        return wrapper

    # Slide 1
    s1 = [
        Paragraph("<b>&bull; Project Title:</b> LeakMind: An Explainable Multi-Evidence Framework for Data-Leakage Detection and Policy-Aware Response", bullet_style),
        Paragraph("<b>&bull; Primary Objective:</b> Build an integrated security framework that detects, attributes, explains, and mitigates multi-stage enterprise data exfiltration.", bullet_style),
        Paragraph("<b>&bull; Specific Objectives:</b>", sub_header_style),
        Paragraph("&bull; Ingest and preprocess multi-source enterprise logs (Logon, Device, File, HTTP, Email).", sub_bullet_style),
        Paragraph("&bull; Combine 4 heterogeneous evidence streams: Behavior AI, Sensitive Data AI, Provenance Graph, and Temporal Correlation.", sub_bullet_style),
        Paragraph("&bull; Eliminate false alarms produced by single-point anomaly detectors on benign employee work.", sub_bullet_style),
        Paragraph("&bull; Provide mathematical, game-theoretic explainability using SHAP for SOC analysts.", sub_bullet_style),
        Paragraph("&bull; Enforce automated, policy-governed mitigations (<b>ALLOW</b>, <b>MONITOR</b>, <b>ALERT</b>, <b>BLOCK</b>).", sub_bullet_style),
    ]
    story.append(make_slide("Slide 1: Project Title & Objectives", s1))
    story.append(Spacer(1, 6))

    # Slide 2
    s2 = [
        Paragraph("<b>The Core Problem:</b>", sub_header_style),
        Paragraph("&bull; <b>High False Positive Rates (FPR):</b> Conventional UEBA detectors flag routine employee behaviors (working late, bulk file copy) as insider threats.", bullet_style),
        Paragraph("&bull; <b>Detection Blindspots:</b> Traditional regex/DLP tools fail to detect multi-stage exfiltration where legitimate read access is followed hours later by USB or cloud staging.", bullet_style),
        Paragraph("&bull; <b>Black-Box Opacity:</b> Deep learning models lack auditable explanations needed for legal compliance and analyst trust.", bullet_style),
        Paragraph("<b>LeakMind's Proposed Solution:</b>", sub_header_style),
        Paragraph("&bull; <b>Multi-Evidence Reasoning:</b> Concurrently evaluates user behavior, content sensitivity, provenance reachability, and temporal kill chains.", bullet_style),
        Paragraph("&bull; <b>Supervised XGBoost Fusion:</b> Captures non-linear evidence interactions to output calibrated risk probabilities (0% – 100%).", bullet_style),
        Paragraph("&bull; <b>Game-Theoretic SHAP Attributions:</b> Decomposes each decision into exact positive risk drivers and negative mitigating factors.", bullet_style),
        Paragraph("&bull; <b>Configurable Policy Governance:</b> Translates continuous risk into 4 operational security responses.", bullet_style),
    ]
    story.append(make_slide("Slide 2: Problem Statement & Proposed Solution", s2))
    story.append(Spacer(1, 6))

    # Slide 3
    s3 = [
        Paragraph("&bull; <b>Phases 1–3 (Data & Features):</b> Ingested CMU CERT r4.2/r1 logs, engineered 18 behavioral/context features over daily sliding windows.", bullet_style),
        Paragraph("&bull; <b>Phase 4 (Behavior AI):</b> Developed Context-Aware Isolation Forest with role clearance and after-hours frequency weighting.", bullet_style),
        Paragraph("&bull; <b>Phase 5 (Sensitive Data AI):</b> Built dual-stage hybrid NLP classifier trained on 10,000 balanced samples (<code>ai4privacy/pii-masking-300k</code> + curated secrets; 5-fold OOF Acc 59.7%, Weighted F1 58.3%, <code>CRITICAL</code> precision 80.8% vs. Rule F1 34.1%).", bullet_style),
        Paragraph("&bull; <b>Phase 6 (Provenance Graph):</b> Implemented NetworkX directed multigraph tracking process-to-file-to-egress reachability.", bullet_style),
        Paragraph("&bull; <b>Phase 7 (Temporal Correlator):</b> Built multi-stage kill chain automaton scoring sequential attack progression with time-decay penalties.", bullet_style),
        Paragraph("&bull; <b>Phase 8 (Risk Fusion):</b> Trained and benchmarked XGBoost against Random Forest and Logistic Regression on 15,004 unified <code>CERT r4.2</code> user-days (994 users, user-disjoint 5-fold <code>GroupKFold</code>).", bullet_style),
        Paragraph("&bull; <b>Phase 9 (SHAP Explainability):</b> Implemented TreeSHAP generating waterfall attributions and natural-language narrative reports.", bullet_style),
        Paragraph("&bull; <b>Phase 10 (Policy Engine):</b> Built 4-tier decision gate (ALLOW, MONITOR, ALERT, BLOCK) with deterministic credential override rules.", bullet_style),
        Paragraph("&bull; <b>Phase 11 (Pipeline & Dashboard):</b> Built master orchestrator and an interactive 9-view Streamlit dashboard for academic demonstration.", bullet_style),
    ]
    story.append(make_slide("Slide 3: Work Completed Till Date (Phases 1–11)", s3))
    story.append(Spacer(1, 6))

    # Slide 4
    s4 = [
        Paragraph("&bull; <b>Stage 1 (Preprocessing):</b> Raw enterprise logs &rarr; Timestamp normalization &rarr; Sessionization &rarr; Feature scaling.", bullet_style),
        Paragraph("&bull; <b>Stage 2 (Four Evidence Streams):</b>", sub_header_style),
        Paragraph("&bull; Behavior AI &rarr; <code>behavior_risk</code> (0–100)", sub_bullet_style),
        Paragraph("&bull; Sensitive Data AI &rarr; <code>sensitivity_risk</code> (0–100)", sub_bullet_style),
        Paragraph("&bull; Provenance Graph &rarr; <code>graph_risk</code> (0–100)", sub_bullet_style),
        Paragraph("&bull; Temporal Correlator &rarr; <code>leakage_chain_score</code> (0–100)", sub_bullet_style),
        Paragraph("&bull; <b>Stage 3 (Risk Fusion):</b> XGBoost evaluates a 10-feature vector &rarr; Calibrated Risk Score (0.0% – 100.0%).", bullet_style),
        Paragraph("&bull; <b>Stage 4 (SHAP Explainability):</b> TreeExplainer calculates exact local Shapley values &phi;<sub>i</sub>(x) for positive risk drivers and mitigators.", bullet_style),
        Paragraph("&bull; <b>Stage 5 (Policy Enforcement):</b> Evaluates risk, sensitivity level, destination, and context &rarr; Triggers ALLOW, MONITOR, ALERT, or BLOCK.", bullet_style),
    ]
    story.append(make_slide("Slide 4: Methodology & System Architecture", s4))
    story.append(Spacer(1, 6))

    # Slide 5
    s5 = [
        Paragraph("<b>Model Benchmark Comparison (CERT r4.2 User-Disjoint 5-Fold GroupKFold, N = 15,004; 10:1 imbalanced):</b>", sub_header_style),
        Paragraph("&bull; <b>Logistic Regression:</b> Acc: 0.8798 | F1: 0.4829 | ROC-AUC: 0.8754 | PR-AUC: 0.4356 | FPR: 9.39%", bullet_style),
        Paragraph("&bull; <b>Random Forest:</b> Acc: 0.9154 | F1: 0.5913 | ROC-AUC: 0.9256 | PR-AUC: 0.6393 | FPR: 6.03%", bullet_style),
        Paragraph("&bull; <b>XGBoost (Production, spw=1.0, thr=0.27):</b> Acc: <b>0.9232</b> | P: <b>0.5628</b> | R: <b>0.6935</b> | F1: <b>0.6213</b> | ROC-AUC: <b>0.9335</b> | PR-AUC: <b>0.6816</b> | FPR: <b>5.39%</b>", bullet_style),
        Paragraph("<b>Incremental Evidence Ablation Findings (User-Disjoint 5-Fold GroupKFold, N = 15,004):</b>", sub_header_style),
        Paragraph("&bull; <b>Behavior AI Only:</b> PR-AUC <b>0.5272</b> | F1 0.5783 | <b>10.48% FPR (1,429 false alarms)</b>.", bullet_style),
        Paragraph("&bull; <b>+ Sensitive Data + Provenance:</b> PR-AUC <b>0.6311</b> (+0.1039) | F1 0.5941 | <b>8.23% FPR (1,123 false alarms)</b>.", bullet_style),
        Paragraph("&bull; <b>All 4 Evidence Sources (XGBoost):</b> PR-AUC <b>0.6816</b> (+0.1544) | F1 <b>0.6213</b> | <b>5.39% FPR (735 false alarms &mdash; 48.6% reduction)</b>.", bullet_style),
        Paragraph("<b>Global Feature Importance (SHAP Ranking):</b>", sub_header_style),
        Paragraph("1. USB Activity (39.65%) &bull; 2. Historical User Deviation (22.74%) &bull; 3. Behavioral Anomaly Risk (15.03%) &bull; 4. Provenance Graph Risk (8.38%) &bull; 5. Destination Egress Risk (5.53%).", bullet_style),
    ]
    story.append(make_slide("Slide 5: Implementation & Experimental Results", s5))
    story.append(Spacer(1, 6))

    # Slide 6
    m_table_data = [
        [Paragraph("Milestone", th_style), Paragraph("Scope & Deliverable", th_style), Paragraph("Status", th_style)],
        [Paragraph("Milestone 1", tc_bold), Paragraph("Dataset Ingestion, Preprocessing & Daily Feature Extraction", tc_style), Paragraph("100% Complete", tc_bold)],
        [Paragraph("Milestone 2", tc_bold), Paragraph("Behavior AI (Isolation Forest) & Sensitive Data AI standalone engines", tc_style), Paragraph("100% Complete", tc_bold)],
        [Paragraph("Milestone 3", tc_bold), Paragraph("Provenance Knowledge Graph & Multi-Stage Temporal Kill Chain Correlator", tc_style), Paragraph("100% Complete", tc_bold)],
        [Paragraph("Milestone 4", tc_bold), Paragraph("Multi-Evidence XGBoost Risk Fusion & Supervised Benchmark Comparisons", tc_style), Paragraph("100% Complete", tc_bold)],
        [Paragraph("Milestone 5", tc_bold), Paragraph("TreeSHAP Local Explainability & 4-Tier Automated Policy Engine", tc_style), Paragraph("100% Complete", tc_bold)],
        [Paragraph("Milestone 6", tc_bold), Paragraph("Interactive Streamlit Dashboard & Controlled End-to-End Simulation Demo", tc_style), Paragraph("100% Complete", tc_bold)],
    ]
    t_milestone = Table(m_table_data, colWidths=[90, 314, 80])
    t_milestone.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), C_NAVY),
        ('GRID', (0, 0), (-1, -1), 0.5, C_LINE),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, C_BG]),
        ('PADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(make_slide("Slide 6: Progress Against Planned Milestones", [t_milestone]))
    story.append(Spacer(1, 6))

    # Slide 7
    s7 = [
        Paragraph("&bull; <b>PAC Feedback 1:</b> <i>\"Single-evidence anomaly detection yields too many false alarms during legitimate off-hours employee work.\"</i><br/>"
                  "&rarr; <b>Action Taken:</b> Integrated contextual weights and fused content sensitivity, provenance, and temporal correlation on unified <code>CERT r4.2</code> (15,004 user-days), raising PR-AUC from 0.5272 to 0.6816 and cutting false positives <b>48.6%</b> (1,429 &rarr; 735 FP; FPR 10.48% &rarr; 5.39%).", bullet_style),
        Paragraph("&bull; <b>PAC Feedback 2:</b> <i>\"Explainability must not rely on post-hoc black-box heuristics or hardcoded rules.\"</i><br/>"
                  "&rarr; <b>Action Taken:</b> Integrated game-theoretic TreeSHAP computing exact additive feature attributions with natural language narrative generation for each individual incident.", bullet_style),
        Paragraph("&bull; <b>PAC Feedback 3:</b> <i>\"Provide automated operational mitigation response rather than just a passive risk score.\"</i><br/>"
                  "&rarr; <b>Action Taken:</b> Implemented a 4-tier configurable Policy Engine (ALLOW, MONITOR, ALERT, BLOCK) with deterministic overrides for critical credential egress.", bullet_style),
        Paragraph("&bull; <b>PAC Feedback 4:</b> <i>\"Ensure models are portable across development laptops without mandatory retraining.\"</i><br/>"
                  "&rarr; <b>Action Taken:</b> Persisted self-contained, zero-retraining model bundles in <code>saved_models/</code> with fitted estimators, scalers, and JSON configs.", bullet_style),
    ]
    story.append(make_slide("Slide 7: PAC Committee Feedback & Actions Taken", s7))
    story.append(Spacer(1, 6))

    # Slide 8
    s8 = [
        Paragraph("&bull; <b>Challenge 1: Telemetry Sparsity in Benchmark Logs:</b> Public datasets lack kernel-level system-call provenance edges.<br/>"
                  "&rarr; <b>Solution:</b> Implemented Graceful Degradation Architecture &mdash; NetworkX graph traversal operates on available audit events and seamlessly mounts DARPA TC Neo4j logs when present.", bullet_style),
        Paragraph("&bull; <b>Challenge 2: SHAP Computation Overhead in Real-Time Streaming:</b> Real-time explainability can introduce latency.<br/>"
                  "&rarr; <b>Solution:</b> Leveraged optimized C++ TreeSHAP implementation on gradient-boosted decision trees, computing local attributions in under 15ms per session.", bullet_style),
        Paragraph("&bull; <b>Challenge 3: Operational Risk of Rigid Policy Thresholds:</b> Fixed boundaries fail across different corporate risk postures.<br/>"
                  "&rarr; <b>Solution:</b> Externalized policy governance into JSON configuration with live interactive threshold tuning in the Streamlit UI.", bullet_style),
    ]
    story.append(make_slide("Slide 8: Current Challenges & Proposed Solutions", s8))
    story.append(Spacer(1, 6))

    # Slide 9
    s9 = [
        Paragraph("&bull; <b>Task 1: Live Cloud Deployment:</b> Host the Streamlit dashboard on Streamlit Community Cloud for public live demonstration.", bullet_style),
        Paragraph("&bull; <b>Task 2: Real-Time Stream Ingestion:</b> Connect pipeline with live streaming ingestion brokers (Kafka / Syslog / Windows Event Forwarding agent).", bullet_style),
        Paragraph("&bull; <b>Task 3: Graph Neural Network (GNN) Exploration:</b> Conduct comparative ablation testing between GNN embeddings and shortest-path graph traversal.", bullet_style),
        Paragraph("&bull; <b>Task 4: Active Learning & Analyst Feedback Loop:</b> Implement analyst feedback storage (<code>analyst_feedback.json</code>) to dynamically update SHAP feature priors.", bullet_style),
    ]
    story.append(make_slide("Slide 9: Work Planned for the Next Phase", s9))
    story.append(Spacer(1, 6))

    # Slide 10
    s10 = [
        Paragraph("&bull; <b>Deliverable 1:</b> Production-grade, modular, and containerized LeakMind detection pipeline.", bullet_style),
        Paragraph("&bull; <b>Deliverable 2:</b> 9-view academic Streamlit dashboard for real-time monitoring and simulated incident investigation.", bullet_style),
        Paragraph("&bull; <b>Deliverable 3:</b> Comprehensive benchmark evaluation reports with ablation tables, ROC curves, and SHAP waterfalls.", bullet_style),
        Paragraph("&bull; <b>Deliverable 4:</b> Research paper draft and complete technical documentation ready for academic publication/thesis defense.", bullet_style),
    ]
    story.append(make_slide("Slide 10: Expected Final Outcomes & Deliverables", s10))

    # Build Document
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Generated PDF successfully: {output_pdf_path}")


if __name__ == "__main__":
    out_dir = Path("reports")
    out_dir.mkdir(parents=True, exist_ok=True)
    p1 = str(out_dir / "ppt_points.pdf")
    build_outline_pdf(p1)
