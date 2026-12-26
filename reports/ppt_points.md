# PAC Presentation Slide-by-Slide Outline

### Slide 1: Project Title & Objectives
- **Project Title:** LeakMind: An Explainable Multi-Evidence Framework for Data-Leakage Detection and Policy-Aware Response
- **Primary Objective:** Build an integrated security framework that detects, attributes, explains, and mitigates multi-stage enterprise data exfiltration.
- **Specific Objectives:**
  - Ingest and preprocess multi-source enterprise logs (Logon, Device, File, HTTP, Email).
  - Combine 4 heterogeneous evidence streams: Behavior AI, Sensitive Data AI, Provenance Graph, and Temporal Correlation.
  - Eliminate false alarms produced by single-point anomaly detectors on benign employee work.
  - Provide mathematical, game-theoretic explainability using SHAP for SOC analysts.
  - Enforce automated, policy-governed mitigations (`ALLOW`, `MONITOR`, `ALERT`, `BLOCK`).

---

### Slide 2: Problem Statement & Proposed Solution
- **The Core Problem:**
  - **High False Positive Rates (FPR):** Conventional UEBA detectors flag routine employee behaviors (working late, bulk file copy) as insider threats.
  - **Detection Blindspots:** Traditional regex/DLP tools fail to detect multi-stage exfiltration where legitimate read access is followed hours later by USB or cloud staging.
  - **Black-Box Opacity:** Deep learning models lack auditable explanations needed for legal compliance and analyst trust.
- **LeakMind's Proposed Solution:**
  - **Multi-Evidence Reasoning:** Concurrently evaluates user behavior, content sensitivity, provenance reachability, and temporal kill chains.
  - **Supervised XGBoost Fusion:** Captures non-linear evidence interactions to output calibrated risk probabilities (0% - 100%).
  - **Game-Theoretic SHAP Attributions:** Decomposes each decision into exact positive risk drivers and negative mitigating factors.
  - **Configurable Policy Governance:** Translates continuous risk into 4 operational security responses.

---

### Slide 3: Work Completed Till Date (Phases 1–11)
- **Phases 1–3 (Data & Features):** Ingested CMU CERT r4.2/r1 logs, engineered 18 behavioral/context features over daily sliding windows.
- **Phase 4 (Behavior AI):** Developed Context-Aware Isolation Forest with role clearance and after-hours frequency weighting.
- **Phase 5 (Sensitive Data AI):** Built dual-stage hybrid NLP classifier trained on 10,000 balanced samples (`ai4privacy/pii-masking-300k` + curated secrets; 5-fold OOF Acc 59.7%, Weighted F1 58.3%, `CRITICAL` precision 80.8% vs. Rule F1 34.1%).
- **Phase 6 (Provenance Graph):** Implemented NetworkX directed multigraph tracking process-to-file-to-egress reachability.
- **Phase 7 (Temporal Correlator):** Built multi-stage kill chain automaton scoring sequential attack progression with time-decay penalties.
- **Phase 8 (Risk Fusion):** Trained and benchmarked XGBoost against Random Forest and Logistic Regression on 15,004 unified `CERT r4.2` user-days (994 users, user-disjoint 5-fold `GroupKFold`).
- **Phase 9 (SHAP Explainability):** Implemented TreeSHAP generating waterfall attributions and natural-language narrative reports.
- **Phase 10 (Policy Engine):** Built 4-tier decision gate (`ALLOW`, `MONITOR`, `ALERT`, `BLOCK`) with deterministic credential override rules.
- **Phase 11 (Pipeline & Dashboard):** Built master orchestrator and an interactive 9-view Streamlit dashboard for academic demonstration.

---

### Slide 4: Methodology & System Architecture
- **Stage 1 (Preprocessing):** Raw enterprise logs → Timestamp normalization → Sessionization → Feature scaling.
- **Stage 2 (Four Evidence Streams):**
  - Behavior AI → `behavior_risk` (0–100)
  - Sensitive Data AI → `sensitivity_risk` (0–100)
  - Provenance Graph → `graph_risk` (0–100)
  - Temporal Correlator → `leakage_chain_score` (0–100)
- **Stage 3 (Risk Fusion):** XGBoost evaluates a 10-feature vector → Calibrated Risk Score (0.0% – 100.0%).
- **Stage 4 (SHAP Explainability):** TreeExplainer calculates exact local Shapley values $\phi_i(x)$ for positive risk drivers and mitigators.
- **Stage 5 (Policy Enforcement):** Evaluates risk, sensitivity level, destination, and context → Triggers `ALLOW`, `MONITOR`, `ALERT`, or `BLOCK`.

---

### Slide 5: Implementation & Experimental Results
- **Model Benchmark Comparison (CERT r4.2 User-Disjoint 5-Fold `GroupKFold`, N = 15,004; 10:1 imbalanced):**
  - **Logistic Regression:** Acc: 0.8798 | F1: 0.4829 | ROC-AUC: 0.8754 | PR-AUC: 0.4356 | FPR: 9.39%
  - **Random Forest:** Acc: 0.9154 | F1: 0.5913 | ROC-AUC: 0.9256 | PR-AUC: 0.6393 | FPR: 6.03%
  - **XGBoost (Production, `spw=1.0`, thr=0.27):** Acc: **0.9232** | P: **0.5628** | R: **0.6935** | F1: **0.6213** | ROC-AUC: **0.9335** | PR-AUC: **0.6816** | FPR: **5.39%**
- **Incremental Evidence Ablation Findings (User-Disjoint 5-Fold `GroupKFold`, N = 15,004):**
  - **Behavior AI Only:** PR-AUC **0.5272** | F1 0.5783 | **10.48% FPR (1,429 false alarms)**.
  - **+ Sensitive Data + Provenance:** PR-AUC **0.6311** (`+0.1039`) | F1 0.5941 | **8.23% FPR (1,123 false alarms)**.
  - **All 4 Evidence Sources (XGBoost):** PR-AUC **0.6816** (`+0.1544`) | F1 **0.6213** | **5.39% FPR (735 false alarms — 48.6% reduction)**.
- **Global Feature Importance (SHAP Ranking):**
  1. USB Activity (39.65%)
  2. Historical User Deviation (22.74%)
  3. Behavioral Anomaly Risk (15.03%)
  4. Provenance Graph Risk (8.38%)
  5. Destination Egress Risk (5.53%)

---

### Slide 6: Progress Against Planned Milestones
| Milestone | Scope & Deliverable | Status |
| :--- | :--- | :---: |
| **Milestone 1** | Dataset Ingestion, Preprocessing & Daily Feature Extraction | **100% Complete** |
| **Milestone 2** | Behavior AI (Isolation Forest) & Sensitive Data AI standalone engines | **100% Complete** |
| **Milestone 3** | Provenance Knowledge Graph & Multi-Stage Temporal Kill Chain Correlator | **100% Complete** |
| **Milestone 4** | Multi-Evidence XGBoost Risk Fusion & Supervised Benchmark Comparisons | **100% Complete** |
| **Milestone 5** | TreeSHAP Local Explainability & 4-Tier Automated Policy Engine | **100% Complete** |
| **Milestone 6** | Interactive Streamlit Dashboard & Controlled End-to-End Simulation Demo | **100% Complete** |

---

### Slide 7: PAC Committee Feedback & Actions Taken
- **PAC Feedback 1:** *"Single-evidence anomaly detection yields too many false alarms during legitimate off-hours employee work."*  
  → **Action Taken:** Integrated contextual weights and fused content sensitivity, provenance, and temporal correlation on unified `CERT r4.2` (`15,004` user-days), raising PR-AUC from `0.5272` to `0.6816` and cutting false positives **48.6%** (`1,429` → `735` FP; FPR `10.48%` → `5.39%`).
- **PAC Feedback 2:** *"Explainability must not rely on post-hoc black-box heuristics or hardcoded rules."*  
  → **Action Taken:** Integrated game-theoretic TreeSHAP computing exact additive feature attributions with natural language narrative generation for each individual incident.
- **PAC Feedback 3:** *"Provide automated operational mitigation response rather than just a passive risk score."*  
  → **Action Taken:** Implemented a 4-tier configurable Policy Engine (`ALLOW`, `MONITOR`, `ALERT`, `BLOCK`) with deterministic overrides for critical credential egress.
- **PAC Feedback 4:** *"Ensure models are portable across development laptops without mandatory retraining."*  
  → **Action Taken:** Persisted self-contained, zero-retraining model bundles in `saved_models/` with fitted estimators, scalers, and JSON configs.

---

### Slide 8: Current Challenges & Proposed Solutions
- **Challenge 1: Telemetry Sparsity in Benchmark Logs:** Public datasets lack kernel-level system-call provenance edges.  
  → **Solution:** Implemented Graceful Degradation Architecture — NetworkX graph traversal operates on available audit events and seamlessly mounts DARPA TC Neo4j logs when present.
- **Challenge 2: SHAP Computation Overhead in Real-Time Streaming:** Real-time explainability can introduce latency.  
  → **Solution:** Leveraged optimized C++ TreeSHAP implementation on gradient-boosted decision trees, computing local attributions in under 15ms per session.
- **Challenge 3: Operational Risk of Rigid Policy Thresholds:** Fixed boundaries fail across different corporate risk postures.  
  → **Solution:** Externalized policy governance into JSON configuration with live interactive threshold tuning in the Streamlit UI.

---

### Slide 9: Work Planned for the Next Phase
- **Task 1: Live Cloud Deployment:** Host the Streamlit dashboard on Streamlit Community Cloud for public live demonstration.
- **Task 2: Real-Time Stream Ingestion:** Connect pipeline with live streaming ingestion brokers (Kafka / Syslog / Windows Event Forwarding agent).
- **Task 3: Graph Neural Network (GNN) Exploration:** Conduct comparative ablation testing between GNN embeddings and shortest-path graph traversal.
- **Task 4: Active Learning & Analyst Feedback Loop:** Implement analyst feedback storage (`analyst_feedback.json`) to dynamically update SHAP feature priors.

---

### Slide 10: Expected Final Outcomes & Deliverables
- **Deliverable 1:** Production-grade, modular, and containerized LeakMind detection pipeline.
- **Deliverable 2:** 9-view academic Streamlit dashboard for real-time monitoring and simulated incident investigation.
- **Deliverable 3:** Comprehensive benchmark evaluation reports with ablation tables, ROC curves, and SHAP waterfalls.
- **Deliverable 4:** Research paper draft and complete technical documentation ready for academic publication/thesis defense.
