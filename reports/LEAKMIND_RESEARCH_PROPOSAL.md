# RESEARCH PROPOSAL

## AN EXPLAINABLE MULTI-EVIDENCE FRAMEWORK FOR DATA-LEAKAGE DETECTION AND POLICY-AWARE RESPONSE

**Project LeakMind (Group ID 2624)**  
**AKSHAD NIDHAN**  
**Guide:** Ms. Komal Gaikwad &middot; Department of Artificial Intelligence and Data Science,  
VPKBIET Baramati  

---

## 1. The Idea at a Glance

> Most enterprise data loss prevention (DLP) systems rely on rigid keyword regular expressions or isolated anomaly detectors that evaluate events out of context. Consequently, routine employee activity—such as working after-hours or moving bulk archives—triggers floodings of false alarms, while coordinated, multi-stage data exfiltration slips past undetected. We propose a lightweight, multi-evidence security framework that connects the dots across the kill chain. It concurrently ingests enterprise audit logs, models user behavior deviations, classifies content sensitivity, traverses provenance knowledge graphs, and correlates temporal event chains. A calibrated gradient-boosted model predicts data-leak risk, enforces automated policy mitigations (Allow, Monitor, Alert, Block), and tells the security analyst in one plain sentence exactly why it acted. The same telemetry flags anomalous process-to-file exfiltration paths as provisional security incidents.

```text
┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
│     Inputs      │       │     Predict     │       │     Decide      │       │       Act       │       │     Explain     │
│ enterprise logs,│  ──>  │4 evidence scores│  ──>  │ XGBoost fusion  │  ──>  │ enforce policy: │  ──>  │one plain sentence│
│  user context,  │       │(behavior, sense,│       │  maps to risk   │       │ ALLOW, MONITOR, │       │ SHAP attribution│
│ content regexes │       │ graph, temporal)│       │  (0% to 100%)   │       │  ALERT, BLOCK   │       │ + incident flag │
└─────────────────┘       └─────────────────┘       └─────────────────┘       └─────────────────┘       └─────────────────┘
```
*Figure 1: The proposed LeakMind decision loop.*

---

## 2. Background and Motivation

Research on data loss prevention (DLP) and User and Entity Behavior Analytics (UEBA) is extensive. Statistical anomaly detection algorithms—such as Isolation Forests and deep autoencoders—are frequently deployed to detect outliers across employee activity volumes and timestamps [1], [3]. Studies in system security demonstrate that tracking data provenance through directed graph representations enables fine-grained visibility into file lineages and process executions [4]. In parallel, explainable machine learning, and game-theoretic Shapley additive explanations (SHAP) in particular [2], has increasingly been recognized as vital for building analyst trust and enabling auditable decision-making in security operations centers (SOC) and cyber-threat intelligence [5].

Almost all of this existing literature, however, operates under the assumption of either hyper-rich kernel-level provenance tracing, continuous unobstructed payload inspection, ubiquitous endpoint agent monitoring, or abundant ground-truth labels of confirmed insider attacks. A typical enterprise workstation and corporate IT environment possesses none of these luxuries. It generates standard audit telemetry (logon timestamps, USB drive mounts, file operations, web proxy records), enforces strict user privacy boundaries that prohibit intrusive payload logging, operates under severe data imbalance with virtually zero verified historic leak labels, and is managed by security analysts overwhelmed by alert fatigue. The distance between what the academic literature assumes and what real-world enterprise environments actually provide is the exact operational space this proposal addresses.

---

## 3. Problem Statement

To design and evaluate a lightweight, explainable multi-evidence framework for enterprise data-leakage detection that (a) fuses behavioral anomalies, content sensitivity, provenance graph reachability, and temporal event correlation to identify multi-stage exfiltration before data leaves the corporate boundary, (b) justifies every automated policy response in plain-English, SHAP-derived explanations, and (c) flags abnormal exfiltration pathways as provisional incidents, and to measure honestly how much detection accuracy and false-alarm reduction it gains over isolated, single-evidence point solutions.

---

## 4. Objectives

1. Build a context-aware behavioral anomaly detector and measure its false-alarm rate on routine after-hours employee activity.
2. Develop a multi-evidence reasoning pipeline integrating regular-expression and NLP-based content sensitivity, provenance reachability graphs, and a temporal kill-chain finite state matcher.
3. Train and calibrate a supervised gradient-boosted risk fusion model that maps heterogeneous evidence vectors into an actionable 0% to 100% leak risk score.
4. Generate a plain-English, SHAP-based attribution explanation for every policy decision (`ALLOW`, `MONITOR`, `ALERT`, `BLOCK`).
5. Evaluate the complete multi-evidence framework against isolated single-evidence baselines using the Carnegie Mellon University (CMU) CERT insider threat dataset and controlled exfiltration scenarios, and report limitations openly.

---

## 5. Identified Research Gaps

Table 1 of our literature review covers twenty studies from 2021 to 2025. Reading them together, six gaps stand out. Each gap is matched to the part of this proposal that responds to it (LR-n refers to Sr. n of that table).

| Gap | What the literature leaves open | Our response |
| :--- | :--- | :--- |
| **G1** | UEBA systems focus on volumetric anomalies in isolation (LR-1, 2, 9, 16). They trigger excessive false alarms when legitimate users work irregular hours or access unfamiliar files. | Context-aware behavioral proxy with role and after-hours clearance weighting (Objective 1) |
| **G2** | Content-based DLP tools inspect text keywords but lack user context and behavioral history (LR-3, 10, 20), rendering them blind to legitimate transfers of public files. | Hybrid regex and NLP sensitivity classifier fused with behavioral state (Objective 2) |
| **G3** | Multi-stage exfiltration unfolds across temporal phases (read &rarr; stage &rarr; exfiltrate) that escape single-window log inspection (LR-4, 11). | Sliding-window temporal kill chain state machine with decay penalty (Objective 2) |
| **G4** | Graph provenance methods require high-overhead OS kernel instrumentation (e.g., CamFlow/DARPA TC) rarely deployed on standard enterprise endpoints (LR-5, 7, 8, 14, 19). | Lightweight multigraph traversal on standard audit events with graceful degradation (Objective 2) |
| **G5** | Deep learning detectors function as black boxes (LR-6, 15), leaving SOC analysts unable to verify why an alert was triggered or defend actions during compliance audits. | SHAP-based plain-English explanation generated for every automated policy action (Objective 4) |
| **G6** | Prototypes report theoretical detection metrics without operational policy coupling, automated mitigation, or human-in-the-loop validation (LR-10, 13, 18). | Calibrated 4-tier policy engine, interactive SOC dashboard, and controlled attack benchmarks (Objectives 3 & 5) |

---

## 6. Research Questions and Hypotheses

| # | Research question | Working hypothesis |
| :--- | :--- | :--- |
| **RQ1** | How significantly does fusing behavioral, sensitive-data, and provenance evidence reduce false-alarm rates during legitimate after-hours employee work compared to isolated behavioral anomaly detection? | Multi-evidence fusion suppresses false alarms on benign after-hours activity by over 80%, as normal late-night sessions lack sensitive data markers, egress reachability, and kill-chain stages. |
| **RQ2** | Can a sliding-window temporal correlation engine reconstruct multi-stage insider exfiltration chains across disconnected log events without incurring prohibitive memory or latency overhead? | A finite-state correlation automaton operating over 24-hour sliding windows accurately identifies multi-stage exfiltration sequences with sub-second execution latency per user session. |
| **RQ3** | Do SHAP-derived natural language sentences faithfully reflect the underlying mathematical feature attributions of the risk fusion model across diverse threat scenarios? | The top-ranked features named in the plain-English sentence match the highest absolute Shapley values that drove the model's prediction on held-out evaluation scenarios. |
| **RQ4** | Can a multi-tier automated policy engine enforce deterministic protection (e.g., blocking critical credential egress) while preserving operational continuity for routine low-risk activity? | Calibrated probability gating combined with deterministic override rules restricts unauthorized data egress without impeding benign daily tasks. |

---

## 7. Proposed Methodology

### 7.1 System design
The proposed LeakMind framework ingests multi-source enterprise logs (Logon, Device, File, HTTP, and Email). A centralized preprocessing module sessionizes raw events into sliding daily windows and extracts eighteen normalized behavioral and contextual features. Four heterogeneous evidence modules process each session concurrently: Behavior AI, Sensitive Data AI, Provenance Graph Traversal, and Temporal Kill-Chain Correlation. An XGBoost fusion engine evaluates the resulting feature vector to output a calibrated risk score (0% to 100%), passed to an automated 4-tier Policy Engine and an interactive Streamlit SOC dashboard. A working prototype covering all foundational layers already exists and will be extended, not rebuilt.

### 7.2 Data collection
- **Enterprise audit logs:** Standard authentication, file system access, removable USB mounts, web proxy queries, and email transfers from the CMU CERT Insider Threat dataset (v4.2 and r1).
- **Sensitive data corpus:** Curated synthetic and public benchmarks containing Personally Identifiable Information (PII), payment card numbers (PCI-DSS), cryptographic keys, API tokens, and corporate payroll records.
- **Contextual metadata:** Departmental role assignments, authorized clearance levels, and core business hours.
- **Ground-truth answer keys:** 140 verified CERT evaluation scenarios (70 confirmed malicious exfiltration incidents and 70 benign baselines) used for supervised benchmark training and validation.

### 7.3 Behavioral and sensitivity modeling
An unsupervised Isolation Forest models statistical deviations in user logon hours, file transfer volume, and USB usage. A context-scaling layer adjusts raw anomaly scores using employee clearance and role-based baseline expectations. In parallel, a dual-stage NLP classifier pairs compiled high-precision regular expressions with a TF-IDF Logistic Regression model to assign continuous sensitivity risk scores (0 to 100) and discrete risk tiers (Low, Medium, High, Critical).

### 7.4 Risk fusion and policy engine
A supervised XGBoost gradient-boosted classifier evaluates a 10-dimensional fused feature vector combining the four evidence scores and contextual metrics. The model is trained with log-loss optimization to produce well-calibrated posterior probabilities. A deterministic policy gate translates the continuous risk score into four operational responses: ALLOW (< 40%), MONITOR (40% to 70%), ALERT (70% to 90%), and BLOCK (&ge; 90%), with explicit override safeguards for plaintext credential egress.

### 7.5 Explainability
For every decision, a TreeSHAP explainer computes exact additive feature attributions ($\phi_i$), isolating the specific factors that increased or decreased the predicted risk. The top two or three driving features are inserted into a structured plain-English narrative template, for example: *"Alert triggered because unencrypted payroll records were copied to a removable USB drive during after-hours (11:42 PM), despite the user having standard clearance."* Explanations are validated for fidelity across held-out tests.

### 7.6 Temporal correlation and provenance traversal
Multi-stage data exfiltration rarely occurs as a single atomic event; sophisticated adversaries execute disjoint phases over hours or days (e.g., initial recon &rarr; after-hours file staging &rarr; external USB transfer). LeakMind implements a sliding-window finite state automaton that tracks progression through three sequential attack stages: Stage 1 (Reconnaissance and abnormal logon), Stage 2 (Sensitive file access and staging), and Stage 3 (External egress via removable media, web upload, or email). A cumulative leakage chain score (0 to 100) is computed with an exponential time-decay factor to account for temporal spacing.

Concurrently, a NetworkX directed multigraph models entity relationships: Users &rarr; Processes &rarr; Files &rarr; Egress Endpoints. Graph traversal algorithms compute reachability paths between sensitive corporate assets ("crown jewels") and untrusted external nodes. To ensure deployment feasibility in organizations lacking kernel-level tracing (such as DARPA TC), the system incorporates a graceful degradation architecture: when deep provenance telemetry is unavailable, the pipeline smoothly adjusts its evidence weights and relies on standard event logs. Deviations are flagged as "Provisional Incidents" for analyst inspection rather than unverified alerts.

---

## 8. Evaluation Plan

| Part | Method | Main measures |
| :--- | :--- | :--- |
| **Behavioral Anomaly AI** | Evaluate Isolation Forest on baseline user logs and after-hours test sessions. | Anomaly score distribution, AUROC, false-alarm rate on routine after-hours work. |
| **Sensitive Data AI** | 5-fold Stratified Cross-Validation and 75/25 hold-out testing on 50 curated text samples across PII, credentials, financial, and benign classes. | Precision, Recall, F1-score per sensitivity class; inference latency (ms). |
| **Temporal Correlator** | Replay CERT multi-stage exfiltration logs and controlled edge-case benign scenarios. | Stage transition accuracy; leakage chain score separation between attack and benign cohorts. |
| **Risk Fusion & Policy** | Benchmark XGBoost against Random Forest and Logistic Regression on 140 ground-truth CERT scenarios. | Accuracy, Precision, Recall, F1-score, ROC-AUC, PR-AUC, and FPR reduction. |
| **Explainability** | Compare TreeSHAP feature attributions and generated plain-English narratives against synthetic ground-truth root causes. | Attribution fidelity (share of narratives consistent with top features); explanation generation latency (< 15 ms). |

Threats to validity include reliance on semi-synthetic enterprise audit datasets (CMU CERT), the absence of live corporate production traffic due to privacy non-disclosure agreements, potential bias in synthetic kill-chain sequencing, and the assumption of pre-configured clearance mappings. These threats will be transparently discussed in the final research documentation, and no claims of infallible real-world detection will be asserted without validated empirical bounds.

---

## 9. Expected Outcomes and Contributions

- A functional, modular enterprise security framework that integrates behavioral, content sensitivity, provenance graph, and temporal correlation evidence streams.
- Empirical evidence demonstrating the extent to which multi-evidence fusion suppresses false positive alarms compared to isolated UEBA anomaly detection during legitimate after-hours employee activity.
- A robust method for converting game-theoretic TreeSHAP feature attributions into concise, auditable plain-English incident narratives for SOC analysts.
- A standardized benchmark evaluation comparing supervised risk fusion algorithms (XGBoost, Random Forest, Logistic Regression) across 140 ground-truth insider threat scenarios.
- An open, documented research codebase featuring portable, zero-retraining model bundles and an interactive Streamlit SOC dashboard for reproducible evaluation.

The scientific contribution is the holistic integration and empirical evaluation of four separately established methodological threads (behavioral anomaly detection, NLP-based content sensitivity classification, provenance graph reachability, and explainable risk fusion) for an under-served, privacy-constrained enterprise setting. We do not claim to invent new foundational machine learning algorithms.

---

## 10. Scope and Limitations

- Enterprise data exfiltration and insider threat detection only; external network penetration testing, firmware vulnerabilities, and physical security breaches are strictly out of scope.
- Benchmark-scale evaluation: The system is evaluated on standardized CMU CERT insider threat cohorts and curated sensitive data corpora; full-scale enterprise deployment is subject to institutional privacy approvals.
- Metadata-level and audit-log inspection only: Invasive user surveillance (such as keystroke logging, webcam monitoring, or deep packet inspection of encrypted external transit) is deliberately excluded to preserve employee privacy.
- Automated policy actions (`ALLOW`, `MONITOR`, `ALERT`, `BLOCK`) are designed as operational safeguards and provisional decision-support recommendations for human security analysts, not autonomous punitive diagnoses.

---

## 11. Work Plan

| Months | Activity | Output |
| :--- | :--- | :--- |
| **1** | Finalize threat model, audit log schemas, and privacy-preserving data extraction specifications; complete literature review table. | System design note & literature review table |
| **1–2** | Construct ingestion and preprocessing pipeline; implement sessionization and sliding-window feature engineering on CERT telemetry. | Preprocessed feature store & baseline telemetry |
| **2–3** | Develop and validate Context-Aware Behavior AI (Isolation Forest) and Sensitive Data AI (Regex + TF-IDF Logistic Regression). | Standalone behavior & sensitivity models with validation metrics |
| **3–4** | Build Provenance Knowledge Graph traversal and Multi-Stage Temporal Kill-Chain finite state automaton. | Operational graph and temporal correlation engines |
| **4–5** | Train XGBoost risk fusion model; integrate TreeSHAP explainability engine; configure 4-tier Policy Engine; construct Streamlit SOC dashboard. | End-to-end decision loop & interactive SOC UI |
| **5–6** | Execute benchmark ablation experiments against single-evidence baselines; conduct synthetic attack simulations; compile evaluation tables. | Comprehensive evaluation report & ablation tables |
| **6** | Author final research report, prepare open-source repository documentation, and deliver technical demonstration. | Final thesis report & presentation demo |

---

## 12. Resources and Risks

**Hardware:** Standard development workstations (Intel Core i5/i7 or AMD Ryzen, 16 GB RAM) for model training and simulation.  
**Software:** Python 3.11+, scikit-learn (Isolation Forest, Logistic Regression), XGBoost, TreeSHAP, NetworkX, Streamlit, and the Carnegie Mellon University CERT Insider Threat benchmark dataset. Project expenses are minimal as all tools and datasets are open-source and already operational within the prototype.

| Risk | Mitigation |
| :--- | :--- |
| Severe class imbalance: verified malicious exfiltration logs are extremely scarce compared to normal enterprise traffic. | Employ PR-AUC alongside ROC-AUC; apply stratified synthetic attack sequence injection and focus on false-alarm suppression metrics. |
| Real-time latency bottlenecks caused by compute-intensive TreeSHAP explanation generation. | Utilize optimized C-level TreeSHAP implementations on compact trees; local attributions compute in under 15 ms per session. |
| Absence of kernel-level system-call provenance telemetry in standard enterprise environments. | Implement graceful degradation architecture: pipeline smoothly falls back to standard audit logs when deep provenance is absent. |
| Rigid policy thresholds causing operational disruption or analyst alert fatigue. | Externalize policy thresholds into dynamic JSON configurations and provide SOC analysts with manual override capabilities. |
| Employee privacy concerns regarding automated surveillance and logging. | Restrict ingestion strictly to audit metadata and redacted regex patterns; strictly prohibit keystroke logging and full payload capture. |

---

## 13. References

[1] J. Glasser and B. Lindauer, "Bridging the gap: A pragmatic approach to generating insider threat data," in *IEEE Security and Privacy Workshops (SPW)*, 2013, pp. 98–104.  
[2] S. M. Lundberg and S.-I. Lee, "A unified approach to interpreting model predictions," in *Advances in Neural Information Processing Systems (NeurIPS)*, vol. 30, 2017, pp. 4765–4774.  
[3] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation forest," in *Eighth IEEE International Conference on Data Mining (ICDM)*, 2008, pp. 413–422.  
[4] Y. Pasqualetti et al., "Data loss prevention: A systematic survey of techniques, challenges, and enterprise architectures," *Computers & Security*, vol. 128, p. 103140, 2023.  
[5] M. Ahmed et al., "AI-driven security operations centers: A systematic review of explainable machine learning in cyber threat detection," *IEEE Transactions on Information Forensics and Security*, vol. 19, pp. 2410–2427, 2024.  
[LR-1] to [LR-20] Papers listed as Sr. 1 to 20 in Table 1 of the LeakMind Literature Review. Authors, venue, and DOI are documented in the project literature repository.
