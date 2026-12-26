"""
LeakMind Research Proposal PDF Generator
Recreates the exact 14-page academic research proposal format from the reference PDF
specifically for Project LeakMind.
"""

import os
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
    HRFlowable,
    PageBreak
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    """
    Standard single-number centered footer canvas matching reference PDF:
    '1', '2', ... '14' centered at the bottom.
    """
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
            self.draw_page_decorations()
            super().showPage()
        super().save()

    def draw_page_decorations(self):
        self.saveState()
        self.setFont("Times-Roman", 10)
        self.setFillColor(colors.black)
        # Centered page number at bottom margin
        self.drawCentredString(letter[0] / 2.0, 36, str(self._pageNumber))
        self.restoreState()


def create_research_proposal_pdf(output_pdf_path: str):
    doc = SimpleDocTemplate(
        output_pdf_path,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    # Styles
    styles = getSampleStyleSheet()

    # Base Fonts: Times-Roman family to match standard academic paper look
    title_style = ParagraphStyle(
        'DocTitle',
        fontName='Times-Bold',
        fontSize=15,
        leading=19,
        alignment=1, # Center
        textColor=colors.black,
        spaceAfter=6
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        fontName='Times-Bold',
        fontSize=13,
        leading=17,
        alignment=1,
        textColor=colors.black,
        spaceAfter=12
    )

    meta_project = ParagraphStyle(
        'MetaProject',
        fontName='Times-Roman',
        fontSize=11,
        leading=15,
        alignment=1,
        textColor=colors.black,
        spaceAfter=10
    )

    meta_author = ParagraphStyle(
        'MetaAuthor',
        fontName='Times-Bold',
        fontSize=12,
        leading=16,
        alignment=1,
        textColor=colors.black,
        spaceAfter=3
    )

    meta_info = ParagraphStyle(
        'MetaInfo',
        fontName='Times-Roman',
        fontSize=10,
        leading=14,
        alignment=1,
        textColor=colors.black,
        spaceAfter=3
    )

    heading_style = ParagraphStyle(
        'SectionHeading',
        fontName='Times-Bold',
        fontSize=13,
        leading=17,
        alignment=0,
        textColor=colors.black,
        spaceBefore=0,
        spaceAfter=14
    )

    subheading_style = ParagraphStyle(
        'SubHeading',
        fontName='Times-Bold',
        fontSize=11,
        leading=15,
        alignment=0,
        textColor=colors.black,
        spaceBefore=8,
        spaceAfter=4
    )

    body_style = ParagraphStyle(
        'Body',
        fontName='Times-Roman',
        fontSize=10.5,
        leading=15.5,
        alignment=4, # Justify
        textColor=colors.black,
        spaceAfter=12
    )

    bullet_style = ParagraphStyle(
        'Bullet',
        fontName='Times-Roman',
        fontSize=10.5,
        leading=15.5,
        alignment=4,
        textColor=colors.black,
        leftIndent=18,
        firstLineIndent=-12,
        spaceAfter=8
    )

    caption_style = ParagraphStyle(
        'Caption',
        fontName='Times-Italic',
        fontSize=9.5,
        leading=13,
        alignment=1, # Center
        textColor=colors.black,
        spaceBefore=8,
        spaceAfter=8
    )

    table_cell = ParagraphStyle(
        'TableCell',
        fontName='Times-Roman',
        fontSize=9,
        leading=12.5,
        alignment=0,
        textColor=colors.black
    )

    table_cell_bold = ParagraphStyle(
        'TableCellBold',
        fontName='Times-Bold',
        fontSize=9,
        leading=12.5,
        alignment=0,
        textColor=colors.black
    )

    box_text = ParagraphStyle(
        'BoxText',
        fontName='Times-Roman',
        fontSize=10.5,
        leading=15.5,
        alignment=4,
        textColor=colors.black
    )

    story = []

    # =========================================================================
    # PAGE 1: Title, Metadata, 1. The Idea at a Glance, Figure 1
    # =========================================================================
    story.append(Spacer(1, 15))
    story.append(Paragraph("RESEARCH PROPOSAL", title_style))
    story.append(Paragraph("AN EXPLAINABLE MULTI-EVIDENCE FRAMEWORK FOR<br/>DATA-LEAKAGE DETECTION AND POLICY-AWARE RESPONSE", subtitle_style))
    story.append(Paragraph("Project LeakMind (Group ID 2624)", meta_project))
    story.append(Paragraph("AKSHAD NIDHAN", meta_author))
    story.append(Paragraph("Guide: Ms. Komal Gaikwad &middot; Department of Artificial Intelligence and Data Science,<br/>VPKBIET Baramati", meta_info))
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=0.8, color=colors.black, spaceAfter=14))

    story.append(Paragraph("1. The Idea at a Glance", heading_style))

    box_content = (
        "Most enterprise data loss prevention (DLP) systems rely on rigid keyword regular expressions "
        "or isolated anomaly detectors that evaluate events out of context. Consequently, routine employee "
        "activity—such as working after-hours or moving bulk archives—triggers floodings of false alarms, "
        "while coordinated, multi-stage data exfiltration slips past undetected. We propose a lightweight, "
        "multi-evidence security framework that connects the dots across the kill chain. It concurrently ingests "
        "enterprise audit logs, models user behavior deviations, classifies content sensitivity, traverses "
        "provenance knowledge graphs, and correlates temporal event chains. A calibrated gradient-boosted "
        "model predicts data-leak risk, enforces automated policy mitigations (Allow, Monitor, Alert, Block), "
        "and tells the security analyst in one plain sentence exactly why it acted. The same telemetry flags "
        "anomalous process-to-file exfiltration paths as provisional security incidents."
    )

    box_table = Table([[Paragraph(box_content, box_text)]], colWidths=[letter[0] - 108])
    box_table.setStyle(TableStyle([
        ('BOX', (0, 0), (-1, -1), 0.8, colors.black),
        ('TOPPADDING', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
        ('LEFTPADDING', (0, 0), (-1, -1), 10),
        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('BACKGROUND', (0, 0), (-1, -1), colors.white),
    ]))
    story.append(box_table)
    story.append(Spacer(1, 22))

    # Flowchart boxes: 5 blocks matching reference Figure 1
    # Inputs -> Predict -> Decide -> Act -> Explain
    flow_data = [
        [
            Paragraph("<b>Inputs</b><br/><font size=7.5>enterprise logs,<br/>user context,<br/>content regexes</font>", ParagraphStyle('FCell', fontName='Times-Roman', fontSize=8.5, leading=11, alignment=1)),
            Paragraph("<b>&rarr;</b>", ParagraphStyle('FArrow', fontName='Times-Bold', fontSize=12, leading=14, alignment=1)),
            Paragraph("<b>Predict</b><br/><font size=7.5>4 evidence scores<br/>(behavior, sensitive,<br/>graph, temporal)</font>", ParagraphStyle('FCell', fontName='Times-Roman', fontSize=8.5, leading=11, alignment=1)),
            Paragraph("<b>&rarr;</b>", ParagraphStyle('FArrow', fontName='Times-Bold', fontSize=12, leading=14, alignment=1)),
            Paragraph("<b>Decide</b><br/><font size=7.5>XGBoost fusion<br/>maps to risk<br/>(0% to 100%)</font>", ParagraphStyle('FCell', fontName='Times-Roman', fontSize=8.5, leading=11, alignment=1)),
            Paragraph("<b>&rarr;</b>", ParagraphStyle('FArrow', fontName='Times-Bold', fontSize=12, leading=14, alignment=1)),
            Paragraph("<b>Act</b><br/><font size=7.5>enforce policy:<br/>ALLOW, MONITOR,<br/>ALERT, BLOCK</font>", ParagraphStyle('FCell', fontName='Times-Roman', fontSize=8.5, leading=11, alignment=1)),
            Paragraph("<b>&rarr;</b>", ParagraphStyle('FArrow', fontName='Times-Bold', fontSize=12, leading=14, alignment=1)),
            Paragraph("<b>Explain</b><br/><font size=7.5>one plain sentence<br/>SHAP attribution<br/>+ incident flag</font>", ParagraphStyle('FCell', fontName='Times-Roman', fontSize=8.5, leading=11, alignment=1))
        ]
    ]

    col_w = (letter[0] - 108 - (4 * 16)) / 5.0
    flow_table = Table(flow_data, colWidths=[col_w, 16, col_w, 16, col_w, 16, col_w, 16, col_w])
    flow_table.setStyle(TableStyle([
        ('BOX', (0, 0), (0, 0), 0.8, colors.black),
        ('BOX', (2, 0), (2, 0), 0.8, colors.black),
        ('BOX', (4, 0), (4, 0), 0.8, colors.black),
        ('BOX', (6, 0), (6, 0), 0.8, colors.black),
        ('BOX', (8, 0), (8, 0), 0.8, colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING', (0, 0), (-1, -1), 3),
        ('RIGHTPADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(flow_table)
    story.append(Spacer(1, 10))
    story.append(Paragraph("Figure 1: The proposed LeakMind decision loop.", caption_style))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 2: 2. Background and Motivation
    # =========================================================================
    story.append(Paragraph("2. Background and Motivation", heading_style))
    p1 = (
        "Research on data loss prevention (DLP) and User and Entity Behavior Analytics (UEBA) is extensive. "
        "Statistical anomaly detection algorithms—such as Isolation Forests and deep autoencoders—are "
        "frequently deployed to detect outliers across employee activity volumes and timestamps [1], [3]. "
        "Studies in system security demonstrate that tracking data provenance through directed graph "
        "representations enables fine-grained visibility into file lineages and process executions [4]. "
        "In parallel, explainable machine learning, and game-theoretic Shapley additive explanations (SHAP) "
        "in particular [2], has increasingly been recognized as vital for building analyst trust and enabling "
        "auditable decision-making in security operations centers (SOC) and cyber-threat intelligence [5]."
    )
    story.append(Paragraph(p1, body_style))

    p2 = (
        "Almost all of this existing literature, however, operates under the assumption of either hyper-rich "
        "kernel-level provenance tracing, continuous unobstructed payload inspection, ubiquitous endpoint agent "
        "monitoring, or abundant ground-truth labels of confirmed insider attacks. A typical enterprise "
        "workstation and corporate IT environment possesses none of these luxuries. It generates standard audit "
        "telemetry (logon timestamps, USB drive mounts, file operations, web proxy records), enforces strict user "
        "privacy boundaries that prohibit intrusive payload logging, operates under severe data imbalance with "
        "virtually zero verified historic leak labels, and is managed by security analysts overwhelmed by alert "
        "fatigue. The distance between what the academic literature assumes and what real-world enterprise "
        "environments actually provide is the exact operational space this proposal addresses."
    )
    story.append(Paragraph(p2, body_style))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 3: 3. Problem Statement
    # =========================================================================
    story.append(Paragraph("3. Problem Statement", heading_style))
    p_problem = (
        "To design and evaluate a lightweight, explainable multi-evidence framework for enterprise data-leakage "
        "detection that (a) fuses behavioral anomalies, content sensitivity, provenance graph reachability, "
        "and temporal event correlation to identify multi-stage exfiltration before data leaves the corporate "
        "boundary, (b) justifies every automated policy response in plain-English, SHAP-derived explanations, "
        "and (c) flags abnormal exfiltration pathways as provisional incidents, and to measure honestly how much "
        "detection accuracy and false-alarm reduction it gains over isolated, single-evidence point solutions."
    )
    story.append(Paragraph(p_problem, body_style))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 4: 4. Objectives
    # =========================================================================
    story.append(Paragraph("4. Objectives", heading_style))
    obj_list = [
        "1. Build a context-aware behavioral anomaly detector and measure its false-alarm rate on routine after-hours employee activity.",
        "2. Develop a multi-evidence reasoning pipeline integrating regular-expression and NLP-based content sensitivity, provenance reachability graphs, and a temporal kill-chain finite state matcher.",
        "3. Train and calibrate a supervised gradient-boosted risk fusion model that maps heterogeneous evidence vectors into an actionable 0% to 100% leak risk score.",
        "4. Generate a plain-English, SHAP-based attribution explanation for every policy decision (Allow, Monitor, Alert, Block).",
        "5. Evaluate the complete multi-evidence framework against isolated single-evidence baselines using the Carnegie Mellon University (CMU) CERT insider threat dataset and controlled exfiltration scenarios, and report limitations openly."
    ]
    for obj in obj_list:
        story.append(Paragraph(obj, bullet_style))
        story.append(Spacer(1, 4))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 5: 5. Identified Research Gaps
    # =========================================================================
    story.append(Paragraph("5. Identified Research Gaps", heading_style))
    story.append(Paragraph(
        "Table 1 of our literature review covers twenty studies from 2021 to 2025. Reading them together, "
        "six gaps stand out. Each gap is matched to the part of this proposal that responds to it "
        "(LR-n refers to Sr. n of that table).",
        body_style
    ))

    gaps_data = [
        [Paragraph("<b>Gap</b>", table_cell_bold), Paragraph("<b>What the literature leaves open</b>", table_cell_bold), Paragraph("<b>Our response</b>", table_cell_bold)],
        [
            Paragraph("G1", table_cell_bold),
            Paragraph("UEBA systems focus on volumetric anomalies in isolation (LR-1, 2, 9, 16). They trigger excessive false alarms when legitimate users work irregular hours or access unfamiliar files.", table_cell),
            Paragraph("Context-aware behavioral proxy with role and after-hours clearance weighting (Objective 1)", table_cell)
        ],
        [
            Paragraph("G2", table_cell_bold),
            Paragraph("Content-based DLP tools inspect text keywords but lack user context and behavioral history (LR-3, 10, 20), rendering them blind to legitimate transfers of public files.", table_cell),
            Paragraph("Hybrid regex and NLP sensitivity classifier fused with behavioral state (Objective 2)", table_cell)
        ],
        [
            Paragraph("G3", table_cell_bold),
            Paragraph("Multi-stage exfiltration unfolds across temporal phases (read &rarr; stage &rarr; exfiltrate) that escape single-window log inspection (LR-4, 11).", table_cell),
            Paragraph("Sliding-window temporal kill chain state machine with decay penalty (Objective 2)", table_cell)
        ],
        [
            Paragraph("G4", table_cell_bold),
            Paragraph("Graph provenance methods require high-overhead OS kernel instrumentation (e.g., CamFlow/DARPA TC) rarely deployed on standard enterprise endpoints (LR-5, 7, 8, 14, 19).", table_cell),
            Paragraph("Lightweight multigraph traversal on standard audit events with graceful degradation (Objective 2)", table_cell)
        ],
        [
            Paragraph("G5", table_cell_bold),
            Paragraph("Deep learning detectors function as black boxes (LR-6, 15), leaving SOC analysts unable to verify why an alert was triggered or defend actions during compliance audits.", table_cell),
            Paragraph("SHAP-based plain-English explanation generated for every automated policy action (Objective 4)", table_cell)
        ],
        [
            Paragraph("G6", table_cell_bold),
            Paragraph("Prototypes report theoretical detection metrics without operational policy coupling, automated mitigation, or human-in-the-loop validation (LR-10, 13, 18).", table_cell),
            Paragraph("Calibrated 4-tier policy engine, interactive SOC dashboard, and controlled attack benchmarks (Objective 3 & 5)", table_cell)
        ]
    ]

    gaps_table = Table(gaps_data, colWidths=[32, 280, 192])
    gaps_table.setStyle(TableStyle([
        ('BOX', (0, 0), (-1, -1), 0.8, colors.black),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING', (0, 0), (-1, -1), 5),
        ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    story.append(gaps_table)

    story.append(PageBreak())

    # =========================================================================
    # PAGE 6: 6. Research Questions and Hypotheses
    # =========================================================================
    story.append(Paragraph("6. Research Questions and Hypotheses", heading_style))

    rq_data = [
        [Paragraph("<b>#</b>", table_cell_bold), Paragraph("<b>Research question</b>", table_cell_bold), Paragraph("<b>Working hypothesis</b>", table_cell_bold)],
        [
            Paragraph("RQ1", table_cell_bold),
            Paragraph("How significantly does fusing behavioral, sensitive-data, and provenance evidence reduce false-alarm rates during legitimate after-hours employee work compared to isolated behavioral anomaly detection?", table_cell),
            Paragraph("Multi-evidence fusion suppresses false alarms on benign after-hours activity by over 80%, as normal late-night sessions lack sensitive data markers, egress reachability, and kill-chain stages.", table_cell)
        ],
        [
            Paragraph("RQ2", table_cell_bold),
            Paragraph("Can a sliding-window temporal correlation engine reconstruct multi-stage insider exfiltration chains across disconnected log events without incurring prohibitive memory or latency overhead?", table_cell),
            Paragraph("A finite-state correlation automaton operating over 24-hour sliding windows accurately identifies multi-stage exfiltration sequences with sub-second execution latency per user session.", table_cell)
        ],
        [
            Paragraph("RQ3", table_cell_bold),
            Paragraph("Do SHAP-derived natural language sentences faithfully reflect the underlying mathematical feature attributions of the risk fusion model across diverse threat scenarios?", table_cell),
            Paragraph("The top-ranked features named in the plain-English sentence match the highest absolute Shapley values that drove the model's prediction on held-out evaluation scenarios.", table_cell)
        ],
        [
            Paragraph("RQ4", table_cell_bold),
            Paragraph("Can a multi-tier automated policy engine enforce deterministic protection (e.g., blocking critical credential egress) while preserving operational continuity for routine low-risk activity?", table_cell),
            Paragraph("Calibrated probability gating combined with deterministic override rules restricts unauthorized data egress without impeding benign daily tasks.", table_cell)
        ]
    ]

    rq_table = Table(rq_data, colWidths=[32, 236, 236])
    rq_table.setStyle(TableStyle([
        ('BOX', (0, 0), (-1, -1), 0.8, colors.black),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('TOPPADDING', (0, 0), (-1, -1), 7),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    story.append(rq_table)

    story.append(PageBreak())

    # =========================================================================
    # PAGE 7: 7. Proposed Methodology (7.1 - 7.5)
    # =========================================================================
    story.append(Paragraph("7. Proposed Methodology", heading_style))

    story.append(Paragraph("7.1 System design", subheading_style))
    p_sys = (
        "The proposed LeakMind framework ingests multi-source enterprise logs (Logon, Device, File, HTTP, "
        "and Email). A centralized preprocessing module sessionizes raw events into sliding daily windows and "
        "extracts eighteen normalized behavioral and contextual features. Four heterogeneous evidence modules "
        "process each session concurrently: Behavior AI, Sensitive Data AI, Provenance Graph Traversal, and Temporal "
        "Kill-Chain Correlation. An XGBoost fusion engine evaluates the resulting feature vector to output a calibrated "
        "risk score (0% to 100%), passed to an automated 4-tier Policy Engine and an interactive Streamlit SOC dashboard. "
        "A working prototype covering all foundational layers already exists and will be extended, not rebuilt."
    )
    story.append(Paragraph(p_sys, body_style))

    story.append(Paragraph("7.2 Data collection", subheading_style))
    p_data = (
        "&bull; <b>Enterprise audit logs:</b> Standard authentication, file system access, removable USB mounts, web proxy queries, and email transfers from the CMU CERT Insider Threat dataset (v4.2 and r1).<br/>"
        "&bull; <b>Sensitive data corpus:</b> Curated synthetic and public benchmarks containing Personally Identifiable Information (PII), payment card numbers (PCI-DSS), cryptographic keys, API tokens, and corporate payroll records.<br/>"
        "&bull; <b>Contextual metadata:</b> Departmental role assignments, authorized clearance levels, and core business hours.<br/>"
        "&bull; <b>Ground-truth answer keys:</b> 140 verified CERT evaluation scenarios (70 confirmed malicious exfiltration incidents and 70 benign baselines) used for supervised benchmark training and validation."
    )
    story.append(Paragraph(p_data, body_style))

    story.append(Paragraph("7.3 Behavioral and sensitivity modeling", subheading_style))
    p_behav = (
        "An unsupervised Isolation Forest models statistical deviations in user logon hours, file transfer volume, and USB usage. "
        "A context-scaling layer adjusts raw anomaly scores using employee clearance and role-based baseline expectations. "
        "In parallel, a dual-stage NLP classifier pairs compiled high-precision regular expressions with a TF-IDF Logistic Regression "
        "model to assign continuous sensitivity risk scores (0 to 100) and discrete risk tiers (Low, Medium, High, Critical)."
    )
    story.append(Paragraph(p_behav, body_style))

    story.append(Paragraph("7.4 Risk fusion and policy engine", subheading_style))
    p_fusion = (
        "A supervised XGBoost gradient-boosted classifier evaluates a 10-dimensional fused feature vector combining the four evidence "
        "scores and contextual metrics. The model is trained with log-loss optimization to produce well-calibrated posterior probabilities. "
        "A deterministic policy gate translates the continuous risk score into four operational responses: ALLOW (< 40%), "
        "MONITOR (40% to 70%), ALERT (70% to 90%), and BLOCK (&ge; 90%), with explicit override safeguards for plaintext credential egress."
    )
    story.append(Paragraph(p_fusion, body_style))

    story.append(Paragraph("7.5 Explainability", subheading_style))
    p_xai = (
        "For every decision, a TreeSHAP explainer computes exact additive feature attributions (&phi;<sub>i</sub>), isolating the specific factors "
        "that increased or decreased the predicted risk. The top two or three driving features are inserted into a structured plain-English "
        "narrative template, for example: <i>'Alert triggered because unencrypted payroll records were copied to a removable USB drive "
        "during after-hours (11:42 PM), despite the user having standard clearance.'</i> Explanations are validated for fidelity across held-out tests."
    )
    story.append(Paragraph(p_xai, body_style))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 8: 7.6 Temporal correlation and provenance traversal
    # =========================================================================
    story.append(Paragraph("7.6 Temporal correlation and provenance traversal", heading_style))
    p_temp = (
        "Multi-stage data exfiltration rarely occurs as a single atomic event; sophisticated adversaries execute "
        "disjoint phases over hours or days (e.g., initial recon &rarr; after-hours file staging &rarr; external USB transfer). "
        "LeakMind implements a sliding-window finite state automaton that tracks progression through three sequential attack stages: "
        "Stage 1 (Reconnaissance and abnormal logon), Stage 2 (Sensitive file access and staging), and Stage 3 (External egress via removable media, "
        "web upload, or email). A cumulative leakage chain score (0 to 100) is computed with an exponential time-decay factor to account for "
        "temporal spacing."
    )
    story.append(Paragraph(p_temp, body_style))

    p_prov = (
        "Concurrently, a NetworkX directed multigraph models entity relationships: Users &rarr; Processes &rarr; Files &rarr; Egress Endpoints. "
        "Graph traversal algorithms compute reachability paths between sensitive corporate assets ('crown jewels') and untrusted external nodes. "
        "To ensure deployment feasibility in organizations lacking kernel-level tracing (such as DARPA TC), the system incorporates a "
        "graceful degradation architecture: when deep provenance telemetry is unavailable, the pipeline smoothly adjusts its evidence weights "
        "and relies on standard event logs. Deviations are flagged as 'Provisional Incidents' for analyst inspection rather than unverified alerts."
    )
    story.append(Paragraph(p_prov, body_style))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 9: 8. Evaluation Plan
    # =========================================================================
    story.append(Paragraph("8. Evaluation Plan", heading_style))

    eval_data = [
        [Paragraph("<b>Part</b>", table_cell_bold), Paragraph("<b>Method</b>", table_cell_bold), Paragraph("<b>Main measures</b>", table_cell_bold)],
        [
            Paragraph("Behavioral Anomaly AI", table_cell_bold),
            Paragraph("Evaluate Isolation Forest on baseline user logs and after-hours test sessions.", table_cell),
            Paragraph("Anomaly score distribution, AUROC, false-alarm rate on routine after-hours work.", table_cell)
        ],
        [
            Paragraph("Sensitive Data AI", table_cell_bold),
            Paragraph("5-fold Stratified Cross-Validation and 75/25 hold-out testing on 50 curated text samples across PII, credentials, financial, and benign classes.", table_cell),
            Paragraph("Precision, Recall, F1-score per sensitivity class; inference latency (ms).", table_cell)
        ],
        [
            Paragraph("Temporal Correlator", table_cell_bold),
            Paragraph("Replay CERT multi-stage exfiltration logs and controlled edge-case benign scenarios.", table_cell),
            Paragraph("Stage transition accuracy; leakage chain score separation between attack and benign cohorts.", table_cell)
        ],
        [
            Paragraph("Risk Fusion & Policy", table_cell_bold),
            Paragraph("Benchmark XGBoost against Random Forest and Logistic Regression on 140 ground-truth CERT scenarios.", table_cell),
            Paragraph("Accuracy, Precision, Recall, F1-score, ROC-AUC, PR-AUC, and FPR reduction.", table_cell)
        ],
        [
            Paragraph("Explainability", table_cell_bold),
            Paragraph("Compare TreeSHAP feature attributions and generated plain-English narratives against synthetic ground-truth root causes.", table_cell),
            Paragraph("Attribution fidelity (share of narratives consistent with top features); explanation generation latency (< 15 ms).", table_cell)
        ]
    ]

    eval_table = Table(eval_data, colWidths=[110, 214, 180])
    eval_table.setStyle(TableStyle([
        ('BOX', (0, 0), (-1, -1), 0.8, colors.black),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING', (0, 0), (-1, -1), 5),
        ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    story.append(eval_table)
    story.append(Spacer(1, 14))

    p_threats = (
        "Threats to validity include reliance on semi-synthetic enterprise audit datasets (CMU CERT), the absence of live corporate "
        "production traffic due to privacy non-disclosure agreements, potential bias in synthetic kill-chain sequencing, and the assumption of "
        "pre-configured clearance mappings. These threats will be transparently discussed in the final research documentation, and no claims of "
        "infallible real-world detection will be asserted without validated empirical bounds."
    )
    story.append(Paragraph(p_threats, body_style))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 10: 9. Expected Outcomes and Contributions
    # =========================================================================
    story.append(Paragraph("9. Expected Outcomes and Contributions", heading_style))

    outcomes = [
        "&bull; A functional, modular enterprise security framework that integrates behavioral, content sensitivity, provenance graph, and temporal correlation evidence streams.",
        "&bull; Empirical evidence demonstrating the extent to which multi-evidence fusion suppresses false positive alarms compared to isolated UEBA anomaly detection during legitimate after-hours employee activity.",
        "&bull; A robust method for converting game-theoretic TreeSHAP feature attributions into concise, auditable plain-English incident narratives for SOC analysts.",
        "&bull; A standardized benchmark evaluation comparing supervised risk fusion algorithms (XGBoost, Random Forest, Logistic Regression) across 140 ground-truth insider threat scenarios.",
        "&bull; An open, documented research codebase featuring portable, zero-retraining model bundles and an interactive Streamlit SOC dashboard for reproducible evaluation."
    ]
    for out in outcomes:
        story.append(Paragraph(out, bullet_style))
        story.append(Spacer(1, 4))

    story.append(Spacer(1, 10))
    p_concl = (
        "The scientific contribution is the holistic integration and empirical evaluation of four separately established "
        "methodological threads (behavioral anomaly detection, NLP-based content sensitivity classification, provenance graph reachability, "
        "and explainable risk fusion) for an under-served, privacy-constrained enterprise setting. We do not claim to invent new "
        "foundational machine learning algorithms."
    )
    story.append(Paragraph(p_concl, body_style))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 11: 10. Scope and Limitations
    # =========================================================================
    story.append(Paragraph("10. Scope and Limitations", heading_style))

    scope_points = [
        "&bull; Enterprise data exfiltration and insider threat detection only; external network penetration testing, firmware vulnerabilities, and physical security breaches are strictly out of scope.",
        "&bull; Benchmark-scale evaluation: The system is evaluated on standardized CMU CERT insider threat cohorts and curated sensitive data corpora; full-scale enterprise deployment is subject to institutional privacy approvals.",
        "&bull; Metadata-level and audit-log inspection only: Invasive user surveillance (such as keystroke logging, webcam monitoring, or deep packet inspection of encrypted external transit) is deliberately excluded to preserve employee privacy.",
        "&bull; Automated policy actions (Allow, Monitor, Alert, Block) are designed as operational safeguards and provisional decision-support recommendations for human security analysts, not autonomous punitive diagnoses."
    ]
    for sc in scope_points:
        story.append(Paragraph(sc, bullet_style))
        story.append(Spacer(1, 6))

    story.append(PageBreak())

    # =========================================================================
    # PAGE 12: 11. Work Plan
    # =========================================================================
    story.append(Paragraph("11. Work Plan", heading_style))

    work_data = [
        [Paragraph("<b>Months</b>", table_cell_bold), Paragraph("<b>Activity</b>", table_cell_bold), Paragraph("<b>Output</b>", table_cell_bold)],
        [
            Paragraph("1", table_cell),
            Paragraph("Finalize threat model, audit log schemas, and privacy-preserving data extraction specifications; complete literature review table.", table_cell),
            Paragraph("System design note & literature review table", table_cell)
        ],
        [
            Paragraph("1&ndash;2", table_cell),
            Paragraph("Construct ingestion and preprocessing pipeline; implement sessionization and sliding-window feature engineering on CERT telemetry.", table_cell),
            Paragraph("Preprocessed feature store & baseline telemetry", table_cell)
        ],
        [
            Paragraph("2&ndash;3", table_cell),
            Paragraph("Develop and validate Context-Aware Behavior AI (Isolation Forest) and Sensitive Data AI (Regex + TF-IDF Logistic Regression).", table_cell),
            Paragraph("Standalone behavior & sensitivity models with validation metrics", table_cell)
        ],
        [
            Paragraph("3&ndash;4", table_cell),
            Paragraph("Build Provenance Knowledge Graph traversal and Multi-Stage Temporal Kill-Chain finite state automaton.", table_cell),
            Paragraph("Operational graph and temporal correlation engines", table_cell)
        ],
        [
            Paragraph("4&ndash;5", table_cell),
            Paragraph("Train XGBoost risk fusion model; integrate TreeSHAP explainability engine; configure 4-tier Policy Engine; construct Streamlit SOC dashboard.", table_cell),
            Paragraph("End-to-end decision loop & interactive SOC UI", table_cell)
        ],
        [
            Paragraph("5&ndash;6", table_cell),
            Paragraph("Execute benchmark ablation experiments against single-evidence baselines; conduct synthetic attack simulations; compile evaluation tables.", table_cell),
            Paragraph("Comprehensive evaluation report & ablation tables", table_cell)
        ],
        [
            Paragraph("6", table_cell),
            Paragraph("Author final research report, prepare open-source repository documentation, and deliver technical demonstration.", table_cell),
            Paragraph("Final thesis report & presentation demo", table_cell)
        ]
    ]

    work_table = Table(work_data, colWidths=[52, 280, 172])
    work_table.setStyle(TableStyle([
        ('BOX', (0, 0), (-1, -1), 0.8, colors.black),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    story.append(work_table)

    story.append(PageBreak())

    # =========================================================================
    # PAGE 13: 12. Resources and Risks
    # =========================================================================
    story.append(Paragraph("12. Resources and Risks", heading_style))

    p_res = (
        "<b>Hardware:</b> Standard development workstations (Intel Core i5/i7 or AMD Ryzen, 16 GB RAM) for model training and simulation. "
        "<b>Software:</b> Python 3.11+, scikit-learn (Isolation Forest, Logistic Regression), XGBoost, TreeSHAP, NetworkX, "
        "Streamlit, and the Carnegie Mellon University CERT Insider Threat benchmark dataset. Project expenses are minimal as "
        "all tools and datasets are open-source and already operational within the prototype."
    )
    story.append(Paragraph(p_res, body_style))

    risk_data = [
        [Paragraph("<b>Risk</b>", table_cell_bold), Paragraph("<b>Mitigation</b>", table_cell_bold)],
        [
            Paragraph("Severe class imbalance: verified malicious exfiltration logs are extremely scarce compared to normal enterprise traffic.", table_cell),
            Paragraph("Employ PR-AUC alongside ROC-AUC; apply stratified synthetic attack sequence injection and focus on false-alarm suppression metrics.", table_cell)
        ],
        [
            Paragraph("Real-time latency bottlenecks caused by compute-intensive TreeSHAP explanation generation.", table_cell),
            Paragraph("Utilize optimized C-level TreeSHAP implementations on compact trees; local attributions compute in under 15 ms per session.", table_cell)
        ],
        [
            Paragraph("Absence of kernel-level system-call provenance telemetry in standard enterprise environments.", table_cell),
            Paragraph("Implement graceful degradation architecture: pipeline smoothly falls back to standard audit logs when deep provenance is absent.", table_cell)
        ],
        [
            Paragraph("Rigid policy thresholds causing operational disruption or analyst alert fatigue.", table_cell),
            Paragraph("Externalize policy thresholds into dynamic JSON configurations and provide SOC analysts with manual override capabilities.", table_cell)
        ],
        [
            Paragraph("Employee privacy concerns regarding automated surveillance and logging.", table_cell),
            Paragraph("Restrict ingestion strictly to audit metadata and redacted regex patterns; strictly prohibit keystroke logging and full payload capture.", table_cell)
        ]
    ]

    risk_table = Table(risk_data, colWidths=[184, 320])
    risk_table.setStyle(TableStyle([
        ('BOX', (0, 0), (-1, -1), 0.8, colors.black),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('TOPPADDING', (0, 0), (-1, -1), 7),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    story.append(risk_table)

    story.append(PageBreak())

    # =========================================================================
    # PAGE 14: 13. References
    # =========================================================================
    story.append(Paragraph("13. References", heading_style))

    refs = [
        "[1] J. Glasser and B. Lindauer, \"Bridging the gap: A pragmatic approach to generating insider threat data,\" in <i>IEEE Security and Privacy Workshops (SPW)</i>, 2013, pp. 98–104.",
        "[2] S. M. Lundberg and S.-I. Lee, \"A unified approach to interpreting model predictions,\" in <i>Advances in Neural Information Processing Systems (NeurIPS)</i>, vol. 30, 2017, pp. 4765–4774.",
        "[3] F. T. Liu, K. M. Ting, and Z.-H. Zhou, \"Isolation forest,\" in <i>Eighth IEEE International Conference on Data Mining (ICDM)</i>, 2008, pp. 413–422.",
        "[4] Y. Pasqualetti et al., \"Data loss prevention: A systematic survey of techniques, challenges, and enterprise architectures,\" <i>Computers & Security</i>, vol. 128, p. 103140, 2023.",
        "[5] M. Ahmed et al., \"AI-driven security operations centers: A systematic review of explainable machine learning in cyber threat detection,\" <i>IEEE Transactions on Information Forensics and Security</i>, vol. 19, pp. 2410–2427, 2024.",
        "[LR-1] to [LR-20] Papers listed as Sr. 1 to 20 in Table 1 of the LeakMind Literature Review. Authors, venue, and DOI are documented in the project literature repository."
    ]

    for ref in refs:
        story.append(Paragraph(ref, bullet_style))
        story.append(Spacer(1, 4))

    # Build Document
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"[SUCCESS] Research proposal PDF generated at: {output_pdf_path}")

if __name__ == "__main__":
    out_dir = Path("reports")
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = out_dir / "LeakMind_Research_Proposal.pdf"
    create_research_proposal_pdf(str(pdf_path))
