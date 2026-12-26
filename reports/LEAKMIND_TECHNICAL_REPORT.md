# LeakMind: Comprehensive Technical Architecture & Evaluation Report

**Document Version:** 1.0.0 (Phases 1–11 Complete)  
**Author/Project:** LeakMind Academic Research Project  
**Repository:** [https://github.com/akshad-n/Leakmind](https://github.com/akshad-n/Leakmind)  

---

## 1. Executive Summary & Research Positioning

### 1.1 Project Objective
**LeakMind** is an explainable, multi-evidence cybersecurity framework designed to detect, attribute, explain, and mitigate complex, multi-stage enterprise data-leakage incidents. 

Traditional Data Loss Prevention (DLP) systems rely on rigid regular-expression keywords or single-point anomaly detection. Such systems suffer from two major flaws:
1. **High False Positive Rates (FPR):** Routine employee behavior (e.g., working late, copying large files) is flagged as malicious.
2. **Detection Blindspots:** Sophisticated insiders disguise exfiltration over multiple temporal stages (e.g., legitimate read $\to$ off-hours staging $\to$ encrypted transfer via removable media or cloud egress).

### 1.2 Academic Research Contribution
LeakMind does **not** claim to invent new foundational ML algorithms (such as Isolation Forest, XGBoost, or SHAP). Rather, LeakMind's **primary scientific contribution** is:
> The **holistic fusion and empirical evaluation of four heterogeneous evidence sources** (user behavior, data sensitivity, graph provenance, and temporal correlation) into a unified risk scoring pipeline with local game-theoretic (SHAP) explanations and policy-aware automated response.

### 1.3 Core Research Question
> *"Does fusing behavioral, sensitive-data, provenance, and temporal evidence improve detection and explainability of multi-stage data-leakage incidents compared with isolated single-evidence baselines?"*

---

## 2. End-to-End System Architecture

```text
                           RAW ENTERPRISE TELEMETRY
            (CERT Insider Threat Logs: Logon, Device, File, HTTP, Email)
                                      │
                                      ▼
                        PREPROCESSING & SESSIONIZATION
            (Time parsing, User window aggregation, Context extraction)
                                      │
                                      ▼
                             FEATURE ENGINEERING
              (Activity counts, After-hours flags, Velocity ratios)
                                      │
        ┌─────────────────────────────┴─────────────────────────────┐
        ▼                             ▼                             ▼
┌──────────────────┐          ┌──────────────────┐          ┌──────────────────┐
│  1. BEHAVIOR AI  │          │2. SENSITIVE DATA │          │  3. PROVENANCE   │
│ Isolation Forest │          │ Hybrid: RegEx +  │          │  KNOWLEDGE GRAPH │
│ + Context Scaling│          │ TF-IDF LogReg    │          │ Traversal & Risk │
└────────┬─────────┘          └────────┬─────────┘          └────────┬─────────┘
         │                             │                             │
         │ Behavior Risk (0-100)       │ Sensitivity Risk (0-100)    │ Graph Risk (0-100)
         └───────────────────────┬─────┴─────────────────────────────┘
                                 │
                                 ▼
                    ┌───────────────────────────┐
                    │  4. TEMPORAL CORRELATION  │
                    │ Multi-Stage Kill Chain    │
                    │ Finite State Matcher      │
                    └────────────┬──────────────┘
                                 │ Leakage Chain Score (0-100)
                                 ▼
                    ┌───────────────────────────┐
                    │  5. XGBOOST RISK FUSION   │
                    │ 10-Feature Vector Input   │
                    │ Log-loss Calibrated Prob  │
                    └────────────┬──────────────┘
                                 │ Final Risk Score (0–100%)
                                 ▼
                    ┌───────────────────────────┐
                    │   6. SHAP EXPLAINABILITY  │
                    │ TreeExplainer Attributions│
                    │ Positive & Negative Drivers│
                    └────────────┬──────────────┘
                                 │ Attributed Narrative
                                 ▼
                    ┌───────────────────────────┐
                    │     7. POLICY ENGINE      │
                    │ Multi-Factor Decision Gate│
                    └────────────┬──────────────┘
                                 │
         ┌───────────────┬───────┴───────┬───────────────┐
         ▼               ▼               ▼               ▼
     [ ALLOW ]     [ MONITOR ]      [ ALERT ]       [ BLOCK ]
     (Risk < 40)   (40 <= R < 70)  (70 <= R < 90)   (Risk >= 90)
```

---

## 3. Telemetry & Datasets Used

### 3.1 Dataset Inventory
| Dataset Name | Source / Version | Purpose in LeakMind | Volume & Characteristics |
| :--- | :--- | :--- | :--- |
| **CERT Insider Threat** | Carnegie Mellon SEI (v4.2 & r1) | Primary training & evaluation baseline | Hundreds of thousands of audit events: `logon.csv`, `device.csv`, `file.csv`, `http.csv`, `email.csv`, `psychometric.csv`. |
| **CERT `r4.2` Cohort** | SEI `r4.2` unified + answer keys | User-disjoint `GroupKFold` evaluation | 15,004 user-days across 994 users (13,640 normal, 1,364 insider; 10:1 imbalanced; all 70 insiders). |
| **Sensitive Data Corpus** | `ai4privacy/pii-masking-300k` + curated | Sensitive Data AI training & evaluation | 10,000 balanced English samples (2,500 per tier: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`). |
| **Synthetic Kill Chain Telemetry** | Controlled attack simulation | End-to-end integration & live demonstration | Multi-stage insider exfiltration scenario (Insider Alice) vs. normal daily worker baseline (Bob). |

### 3.2 Preprocessing & Data Transformation
- **Sessionization:** Individual log entries are grouped by `(user_id, date)` and sliding 24-hour windows.
- **After-Hours Normalization:** Timestamps are evaluated against enterprise core hours (08:00–18:00 local time Monday–Friday). Weekend and nocturnal activity is parsed into dedicated after-hours frequency counters.
- **Missing Value Imputation:** Missing device IDs, URLs, and file paths are imputed with dedicated categorical tokens (`UNKNOWN_DEVICE`, `INTERNAL_NET`).

---

## 4. Machine Learning & Analytical Models

LeakMind uses four specialized machine learning and analytical models across its pipeline:

### 4.1 Module 1: Behavior AI (Unsupervised Anomaly Detection)
- **Algorithm:** **Isolation Forest** (`sklearn.ensemble.IsolationForest`)
- **Mathematical Principle:** Tree ensemble that isolates anomalies by randomly selecting a feature and splitting value. Anomalies require fewer recursive partitions to isolate than normal cluster points.
- **Hyperparameters:**
  - `n_estimators`: 100 trees
  - `contamination`: 0.01 (assumes top 1% extreme outliers)
  - `max_samples`: `'auto'` ($\min(256, n)$)
  - `random_state`: 42
- **Preprocessor:** `StandardScaler` (zero mean, unit variance)
- **Context-Aware Scaling Function:**
  $$\text{Context Score} = \sum_{k} w_k \cdot \text{Factor}_k$$
  $$\text{Behavior Risk} = \text{Clip}\left(\frac{1 - \text{Raw Score}}{2} \times 100 \times (1 + \text{Context Score}), 0, 100\right)$$
  - Weights: $w_{\text{after\_hours}}=0.5$, $w_{\text{usb}}=1.2$, $w_{\text{destination}}=1.5$, $w_{\text{role}}=0.8$.

### 4.2 Module 2: Sensitive Data AI (Hybrid NLP + Rule Classifier)
- **Architecture:** Dual-stage hybrid engine.
  1. **Deterministic Rule Engine:** High-precision compiled regular expressions (`re.Pattern`) matching:
     - Private RSA/DSA keys (`-----BEGIN PRIVATE KEY-----`)
     - Cloud credentials (AWS access keys `AKIA[0-9A-Z]{16}`, generic API keys)
     - Financial indicators (Credit card numbers, IBANs, payroll compensation)
     - Personal Identifiable Information (SSN `\d{3}-\d{2}-\d{4}`)
  2. **Machine Learning Classifier:**
     - **Algorithm:** Multiclass Logistic Regression (`sklearn.linear_model.LogisticRegression`)
     - **Feature Extractor:** TF-IDF Vectorizer (`ngram_range=(1, 2)`, `max_features=1200`, `sublinear_tf=True`)
     - **Regularization:** $C=1.5$, `max_iter=300`, `random_state=42`
- **Output:** Categorical sensitivity level (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and continuous `sensitivity_risk` $\in [0, 100]$.

### 4.3 Module 3: Provenance Knowledge Graph (Graph Traversal Engine)
- **Graph Library:** `NetworkX` (with architectural abstraction for `Neo4j` Bolt driver).
- **Graph Topology:**
  - **Node Types:** `User`, `Process`, `File`, `Socket/Destination`, `Device`
  - **Edge Types:** `LOGGED_INTO`, `SPAWNED`, `READ`, `WRITTEN_TO`, `MOUNTED`, `EGRESSED_TO`
- **Analytical Graph Traversal:**
  - Shortest path search from sensitive source entities to external egress nodes.
  - Cycle detection for file staging loops.
  - Reachability analysis:
    $$\text{Graph Risk} = \min(100, 40 \times N_{\text{attack\_paths}} + 25 \times N_{\text{untrusted\_egress}})$$

### 4.4 Module 4: Temporal Correlation (Kill Chain Automaton)
- **Algorithm:** Deterministic Finite State Automaton (FSA) with time-window decay.
- **Target Attack Stages:**
  1. `RECON` (Sensitive file search / off-hours login)
  2. `ACCESS` (High-volume file read operations)
  3. `STAGING` (Compression / archive creation / directory movement)
  4. `EXFILTRATION` (USB copy / cloud upload)
- **Mathematical Formula:**
  $$\text{Leakage Chain Score} = \min\left(100.0, \sum_{s \in \text{Stages}} W_s \cdot e^{-\lambda \Delta t_s}\right)$$
  Where $W_{\text{recon}}=15$, $W_{\text{access}}=25$, $W_{\text{staging}}=25$, $W_{\text{exfil}}=35$, and $\Delta t$ represents inter-stage latency.

### 4.5 Module 5: Risk Fusion Engine (Supervised Classifier)
- **Primary Model:** **XGBoost Classifier** (`xgboost.XGBClassifier`)
- **Comparative Baselines:**
  - Random Forest Classifier (`sklearn.ensemble.RandomForestClassifier`)
  - Regularized Logistic Regression (`sklearn.linear_model.LogisticRegression`)
- **XGBoost Hyperparameters:**
  - `n_estimators`: 100
  - `max_depth`: 4
  - `learning_rate`: 0.05
  - `subsample`: 0.8
  - `colsample_bytree`: 0.6
  - `colsample_bynode`: 0.6
  - `eval_metric`: `'logloss'`
  - `random_state`: 42
- **Output:** Calibrated continuous risk probability $P(\text{Malicious} \mid X) \in [0.0, 1.0]$ mapped to Risk Score $0.0\% - 100.0\%$.

---

## 5. Comprehensive Feature Inventory

The Risk Fusion engine evaluates a curated 10-feature vector representing the four distinct dimensions of evidence:

| Feature Name | Evidence Dimension | Data Type | Range | Description & Source |
| :--- | :--- | :--- | :--- | :--- |
| `behavior_risk` | Behavior AI | Float | $[0.0, 100.0]$ | Inverted and normalized Isolation Forest anomaly score scaled by contextual weight. |
| `sensitivity_risk` | Sensitive Data AI | Float | $[0.0, 100.0]$ | Highest sensitivity score across accessed file content and transmission metadata. |
| `graph_risk` | Provenance Graph | Float | $[0.0, 100.0]$ | Structural risk calculated from process-to-file-to-network reachability graph paths. |
| `leakage_chain_score` | Temporal Correlator | Float | $[0.0, 100.0]$ | Multi-stage kill chain progression score within sliding time windows. |
| `destination_risk` | Contextual Telemetry | Float | $[0.0, 100.0]$ | Reputation risk score of destination URL, domain, or IP address. |
| `historical_user_risk` | Baseline Behavior | Float | $[0.0, 100.0]$ | Historical moving average anomaly score for the specific user account. |
| `after_hours_activity` | Temporal Telemetry | Integer | $[0, \infty)$ | Total event count occurring outside enterprise operating hours (18:00–08:00 / weekends). |
| `usb_activity` | Device Telemetry | Integer | $[0, \infty)$ | Number of removable storage drive connections or file copies to USB media. |
| `new_device` | Device Telemetry | Binary | $\{0, 1\}$ | Indicator flag: device ID has not been previously registered to this user. |
| `external_destination` | Network Telemetry | Binary | $\{0, 1\}$ | Indicator flag: egress network traffic is directed to an external or untrusted endpoint. |

---

## 6. Explainable AI (SHAP) Implementation

### 6.1 Game-Theoretic Formulation
To prevent "black box" decisions, LeakMind applies **SHAP (SHapley Additive exPlanations)** based on cooperative game theory. For any incident feature vector $x$:
$$f(x) = \phi_0 + \sum_{i=1}^{M} \phi_i(x)$$
- $f(x)$: Model prediction in log-odds space.
- $\phi_0$: Base value (expected prediction over training dataset, evaluated at $-2.3026$ in log-odds space on imbalanced `10:1` `CERT r4.2`).
- $\phi_i(x)$: Local attribution value of feature $i$ for this specific incident.

### 6.2 Empirical Global Feature Importance Ranking
Calculated across the complete `CERT r4.2` evaluation cohort ($N = 15{,}004$ user-days across `994` users; `13,640` normal / `1,364` insider):

| Rank | Feature | Meaning | Mean \|SHAP\| | Relative Importance | Primary Direction |
| :---: | :--- | :--- | :---: | :---: | :--- |
| **1** | `usb_activity` | Removable storage use | **1.3750** | **39.65%** | Risk Mitigator |
| **2** | `historical_user_risk` | Activity deviation (log-scaled) | **0.7886** | **22.74%** | Risk Mitigator |
| **3** | `behavior_risk` | Behavioral anomaly | **0.5214** | **15.03%** | Risk Mitigator |
| **4** | `graph_risk` | Provenance graph risk | **0.2907** | **8.38%** | Risk Mitigator |
| **5** | `destination_risk` | Untrusted destination | **0.1919** | **5.53%** | Risk Mitigator |
| **6** | `after_hours_activity` | After-hours behavior | **0.1253** | **3.61%** | Risk Mitigator |
| **7** | `sensitivity_risk` | Sensitive URL/content access | **0.0581** | **1.68%** | Risk Driver |
| **8** | `external_destination` | External cloud/leak domain | **0.0569** | **1.64%** | Risk Mitigator |
| **9** | `leakage_chain_score` | Multi-stage kill chain | **0.0402** | **1.16%** | Risk Mitigator |
| **10** | `new_device` | Unregistered device | **0.0201** | **0.58%** | Risk Mitigator |

### 6.3 Automated Natural-Language Explanation Example
For the controlled multi-stage attack demo (`INSIDER_ALICE`):
```text
Final Risk: 78% [TIER: HIGH -> RULE_CRITICAL_EGRESS_BLOCK (> 74.2%)]

Multi-stage leakage chain: high contribution
USB activity: high contribution
Sensitive file access: high contribution
Behavioral anomaly risk: moderate contribution
Historical activity deviation: moderate contribution
After-hours behavior: moderate contribution
Destination egress risk: moderate contribution
External destination: low contribution
```
For the benign baseline employee (`NORMAL_BOB`), the system outputs **Final Risk: 4.1% (`LOW`, sensitivity `15.2% LOW`) -> `ALLOW`**.

---

## 7. Configurable Policy Engine

### 7.1 Decision Tiers & Default Governance Boundaries
The policy engine translates continuous risk scores and contextual factors into discrete operational actions:

| Risk Tier | Risk Range | Default Decision | Operational Security Action |
| :--- | :---: | :---: | :--- |
| **Low Risk** | $0.0\% \le \text{Risk} < 40.0\%$ | **`ALLOW`** | Permit operation; routine passive audit log retained. |
| **Medium Risk** | $40.0\% \le \text{Risk} < 70.0\%$ | **`MONITOR`** | Enable continuous session recording, increase telemetry verbosity. |
| **High Risk** | $70.0\% \le \text{Risk} < 90.0\%$ | **`ALERT / APPROVAL`** | Dispatch SOC alert; require manager/analyst 2-factor sign-off. |
| **Critical Risk** | $\text{Risk} \ge 90.0\%$ | **`BLOCK`** | Terminate process, revoke network access, isolate workstation. |

*Disclaimer: Policy thresholds (40, 70, 90) represent initial heuristic baseline boundaries and are fully configurable via [`saved_models/policy/policy_config.json`](file:///c:/Users/USER/OneDrive/Desktop/leakmind%20project/saved_models/policy/policy_config.json).*

### 7.2 Multi-Factor Policy Rules
In addition to threshold evaluation, the policy engine enforces deterministic governance overrides:
1. **Rule 1 (`RULE_CRITICAL_EGRESS_BLOCK`):** If $\text{Risk} \ge 90\%$ **AND** Sensitivity is `CRITICAL` **AND** Destination is External $\to$ `BLOCK`.
2. **Rule 2 (`RULE_MASS_EXFIL_BLOCK`):** If $\text{Risk} \ge 85\%$ **AND** USB activity detected with sensitive files $\to$ `BLOCK`.
3. **Rule 3 (`RULE_AFTER_HOURS_ELEVATION`):** If $60\% \le \text{Risk} < 70\%$ **AND** Activity is After-Hours $\to$ Escalate from `MONITOR` to `ALERT / APPROVAL`.

---

## 8. Empirical Evaluation & Ablation Results

All Phase 8 metrics below are trained and evaluated **strictly on unified CMU CERT `r4.2`** (`15,004` user-days across `994` users: `13,640` normal / `1,364` insider, `10:1` imbalanced, zero placeholders, zero label conditioning) using **user-disjoint 5-fold `GroupKFold`** grouped by `user`.
- **Phase 4 Behavior AI** (`244,657` normal train, `3,804` user-disjoint test): Baseline IF F1 `0.2516`, PR-AUC `0.3222`, FPR `3.85%` → Context-Aware F1 `0.3621`, Recall `0.8801`, PR-AUC **`0.5142`**, FPR `22.50%`.
- **Phase 5 Sensitivity AI** (`10,000` balanced rows: `2,500`/class from `ai4privacy/pii-masking-300k` + `sensitive_data.csv`, 5-fold Stratified OOF, strict regex-free thresholds): Rule Engine Acc `0.4078` / Weighted F1 `0.3413` → Hybrid Acc **`0.5974`** / Weighted F1 **`0.5827`** (`CRITICAL` precision **`0.8079`**, `LOW` recall `0.7836`, `MEDIUM` recall `0.7332`).
- **Phase 7 Temporal Correlator** (`15,004` `r4.2` user-days): Precision `0.4923`, Recall `0.0704`, Acc `0.9089`, `99` false alerts; trigger rate by scenario: `normal` **`0.73%`**, `r4.2-1` **`43.59%`**, `r4.2-3` `10.00%`, `r4.2-2` `2.19%`.

### 8.1 Model Benchmark Comparison (User-Disjoint 5-Fold `GroupKFold`, $N = 15{,}004$)

| Model Architecture | Opt. Thr. | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC | FPR | FNR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression** | 0.25 | 0.8798 | 0.3966 | 0.6173 | 0.4829 | 0.8754 | 0.4356 | 9.39% | 38.27% |
| **Random Forest** | 0.31 | 0.9154 | 0.5273 | 0.6730 | 0.5913 | 0.9256 | 0.6393 | 6.03% | 32.70% |
| **XGBoost (Selected, `spw=1.0`)** | **0.27** | **0.9232** | **0.5628** | **0.6935** | **0.6213** | **0.9335** | **0.6816** | **5.39%** | **30.65%** |

### 8.2 Incremental Evidence Ablation Study (User-Disjoint 5-Fold `GroupKFold`, $N = 15{,}004$)

| Ablation Configuration | Feats | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC | FPR (FP count) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Behavior AI Only** | 5 | 0.8896 | 0.4429 | 0.8328 | 0.5783 | 0.9197 | 0.5272 | 10.48% (1,429 FP) |
| **2. Behavior + Sensitivity** | 6 | 0.8994 | 0.4669 | 0.7559 | 0.5773 | 0.9194 | 0.5443 | 8.63% (1,177 FP) |
| **3. Behavior + Sensitivity + Provenance** | 9 | 0.9043 | 0.4834 | 0.7705 | 0.5941 | 0.9263 | 0.6311 | 8.23% (1,123 FP) |
| **4. All Evidence + Temporal Kill Chain (RF)** | 10 | 0.9154 | 0.5273 | 0.6730 | 0.5913 | 0.9256 | 0.6393 | 6.03% (823 FP) |
| **5. Full XGBoost Fusion Pipeline** | 10 | **0.9232** | **0.5628** | **0.6935** | **0.6213** | **0.9335** | **0.6816** | **5.39% (735 FP)** |

**Key Academic Takeaway:** Across `15,004` real user-disjoint `CERT r4.2` user-days, **PR-AUC climbed monotonically with every evidence layer** (`0.5272` → `0.5443` → `0.6311` → `0.6393` → **`0.6816`**, **`+0.1544`** over Behavior-only), while **false positives dropped 48.6%** (`1,429` → **`735` FP**, FPR `10.48%` → `5.39%`). Standalone Phase 6 sample (`darpa_tc_events.csv`) remains a curated 29-event (5-user) validation fixture.

*Policy batch summary (`15,004` real XGBoost evaluations, OOF-derived thresholds `17.6 / 27.0 / 74.2`): **`12,698 ALLOW`**, **`503 MONITOR`**, **`1,326 ALERT / APPROVAL`**, **`477 BLOCK`** (`286` `RULE_HIGH_RISK_BLOCK`, `178` `RULE_AFTER_HOURS_USB_BLOCK`, `13` `RULE_CRITICAL_EGRESS_BLOCK`).*

---

## 9. Technical Q&A / Viva Reference Guide

### Q1: Why did you choose Isolation Forest for Behavior AI instead of Autoencoders or One-Class SVM?
> **Answer:** Isolation Forest scales linearly with large datasets ($O(n \log n)$), requires significantly less compute than neural autoencoders, and does not require complex hyperparameter tuning. Most importantly, Isolation Forest isolates anomalies explicitly rather than profiling normal data density, making it less susceptible to the "curse of dimensionality" and data drift in enterprise telemetry.

### Q2: Why is XGBoost used for Risk Fusion rather than simple weighted averaging?
> **Answer:** Weighted averaging assumes independent, linear contributions from each evidence source. In reality, data leakage involves non-linear interactions: for example, after-hours activity alone is harmless, and accessing sensitive data alone is routine, but the *joint presence* of sensitive data + after-hours logon + USB staging indicates malicious intent. XGBoost captures high-order feature interactions, produces calibrated probabilities, and directly interfaces with TreeSHAP for exact local explainability.

### Q3: What is the difference between Graph Risk and Temporal Chain Score?
> **Answer:** 
> - **Graph Risk (Structural):** Captures *spatial provenance*—which processes touched which files and connected to which sockets, traversing the chain of custody across system entities.
> - **Temporal Chain Score (Sequential):** Captures *time-ordered causality*—verifying that events followed a multi-stage attack lifecycle (Recon $\to$ Access $\to$ Stage $\to$ Exfiltrate) within bounded time intervals, decaying if steps occurred months apart.

### Q4: How does SHAP guarantee fair feature attribution?
> **Answer:** SHAP is uniquely grounded in cooperative game theory (Shapley values). It is the only attribution method that mathematically satisfies four essential properties: **Efficiency** (sum of attributions equals difference from base value), **Symmetry** (identical contributors receive identical credit), **Dummy** (features with no impact receive zero attribution), and **Additivity** (attributions can be summed across ensemble trees).

### Q5: How does LeakMind handle missing telemetry or datasets?
> **Answer:** LeakMind incorporates a **Graceful Degradation Architecture**. If an optional telemetry source (such as DARPA provenance logs or deep PII corpus) is absent, the corresponding interface reports status `NOT_AVAILABLE`, and downstream fusion modules automatically apply default baseline priors without throwing unhandled exceptions.

---

## 10. Summary File Map

```text
Leakmind/
├── dashboard/
│   └── app.py                     # 9-View Streamlit Academic Dashboard
├── src/
│   ├── pipeline.py                # End-to-End Master Pipeline Orchestrator
│   ├── context_behavior.py        # Context-Aware Isolation Forest (Behavior AI)
│   ├── sensitivity.py             # Hybrid Regex + TF-IDF Classifier (Sensitive Data AI)
│   ├── provenance.py              # Provenance Knowledge Graph Traversal Engine
│   ├── temporal.py                # Multi-Stage Kill Chain Temporal Correlator
│   ├── fusion.py                  # XGBoost Multi-Evidence Risk Fusion Engine
│   ├── explainability.py          # TreeSHAP Risk Explainer & Narrative Generator
│   ├── policy.py                  # Configurable 4-Tier Automated Policy Engine
│   ├── preprocessing.py           # CERT Telemetry Extraction & Normalization
│   └── feature_engineering.py     # Session & Context Feature Aggregation
├── saved_models/                  # Zero-retraining portable model bundles (JSON & joblib)
├── reports/                       # Empirical evaluation & ablation benchmark reports
└── demo_leakage_scenario.py       # Controlled insider attack vs. benign baseline demo
```
