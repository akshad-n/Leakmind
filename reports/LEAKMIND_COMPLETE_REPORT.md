# LeakMind: Complete Project Report

**Explainable Multi-Evidence Framework for Data-Leakage Detection and Policy-Aware Response**  
**Repository:** https://github.com/akshad-n/Leakmind (`main`) · **Version:** v1.0.0 (Phases 0–11 Complete) · **Date:** December 27, 2026

> **Executive Summary:** LeakMind acts like a smart security guard for a company's data. Instead of relying on a single alarm (which produces many false positives) or rigid keyword checks (which miss multi-step leaks), it fuses **four independent security clues** — **user behavior**, **file/text sensitivity**, **provenance graph paths**, and **temporal attack timelines** — into one calibrated `0–100%` risk score using **XGBoost**, explains every score with **SHAP**, and triggers a policy action (`ALLOW`, `MONITOR`, `ALERT / APPROVAL`, or `BLOCK`).  
> On **15,004 real user-disjoint `CERT r4.2` user-days** (`5-fold GroupKFold`), fusing all four clues improved **PR-AUC from `0.5272` to `0.6816` (`+0.1544`)** and **cut false positives by `48.6%` (`1,429` → `735` FP, FPR `5.39%`)**.

---

## 1. Problem Statement, Research Question & Uniqueness

### 1.1 The Problem
Real data leaks rarely happen in a single event. An insider might log in after hours, open a sensitive compensation file, connect a USB drive, copy/stage an archive, and upload it externally. Isolated detectors miss this picture:
- **Anomaly detectors alone** flag busy, legitimate employees (high false positives).
- **Keyword/regex rules alone** ignore context (e.g., an authorized HR employee reading a salary file vs. someone uploading it to Mega/Dropbox at midnight).

### 1.2 Research Positioning (Honest Contribution)
LeakMind **does not claim to invent** Isolation Forest, XGBoost, SHAP, or Knowledge Graphs. Its contribution is:
> Integrating four heterogeneous security clues into one lightweight, explainable, non-GNN, end-to-end framework with automated policy-aware response — empirically verified through strict user-disjoint ablation.

### 1.3 What Makes LeakMind Unique
1. **Four clues fused together** (behavior + sensitivity + provenance graph + temporal timeline) instead of one detector (`-48.6%` false positives vs. behavior alone).
2. **Clear attack story + SHAP explanation** — shows both the reconstructed step-by-step path (`READ_FILE → CONNECTED_USB → FILE_COPY_STAGE → UPLOAD_TO_CLOUD`) and exact positive/negative SHAP attributions.
3. **Actionable Policy Engine** — goes beyond `0`/`1` predictions to output `ALLOW`, `MONITOR`, `ALERT / APPROVAL`, or `BLOCK`, plus deterministic safety overrides for verified secret egress (`RULE_VERIFIED_SECRET_EGRESS_BLOCK`).
4. **Leak-free evaluation** — strict user-disjoint 5-fold `GroupKFold`, explicit dataset caveats, and full error auditing in [`data/processed/validation_errors.csv`](../data/processed/validation_errors.csv).
5. **Zero-retraining portability** — heavy training runs in Google Colab; compact `saved_models/` artifacts load locally or on Streamlit Community Cloud with graceful in-memory NetworkX fallback (no mandatory Neo4j server).

---

## 2. How LeakMind Works (End-to-End Architecture)

```mermaid
flowchart TD
    A["Raw Logs: Logon, USB, File, Email, HTTP, Text"] --> B["Preprocessing & Sessionization"]
    B --> C["Behavior AI (Phase 4): Isolation Forest + Context"]
    B --> D["Sensitive Data AI (Phase 5): Regex + TF-IDF LogReg"]
    B --> E["Provenance Graph (Phase 6): NetworkX / Neo4j Traversal"]
    C --> F["Temporal Correlator (Phase 7): Multi-Stage Kill Chain"]
    D --> F
    E --> F
    F --> G["XGBoost Risk Fusion (Phase 8): 10 Features -> 0-100%"]
    G --> H["SHAP Explainability (Phase 9): TreeExplainer Drivers"]
    H --> I["Policy Engine (Phase 10): Governance & Overrides"]
    I --> J["ALLOW"]
    I --> K["MONITOR"]
    I --> L["ALERT / APPROVAL"]
    I --> M["BLOCK"]
```

| Stage | Module / File | Input → Output | How It Works |
| :---: | :--- | :--- | :--- |
| 1 | Preprocessing | Raw CSV/JSON logs → aligned events | Sessionizes by `(user, day)`, flags after-hours events, normalizes polymorphic keys |
| 2 | Behavior AI (`src/context_behavior.py`) | 15 telemetry features → `behavior_risk` (`0–100`) | 200-tree Isolation Forest scaled by context (after-hours, USB, destination, role) |
| 3 | Sensitive Data AI (`src/sensitivity.py`) | Text / filenames → `sensitivity_risk` + tier | Deterministic regex (SSN, IBAN, cards/Luhn, keys) + balanced TF-IDF Logistic Regression |
| 4 | Provenance Graph (`src/provenance.py`) | System entities → `graph_risk` + attack paths | Classical multi-hop causal traversal (`User → Process → File → USB/Cloud/IP`), no GNN |
| 5 | Temporal Correlator (`src/temporal.py`) | Ordered events → `leakage_chain_score` | Deterministic state-machine matching multi-stage exfiltration sequences |
| 6 | Risk Fusion (`src/fusion.py`) | 10-feature vector → `final_risk` (`0–100%`) | Calibrated XGBoost classifier (`thr=0.27`), benchmarked vs. LR & RF |
| 7 | SHAP Explainer (`src/explainability.py`) | XGBoost + vector → ranked drivers | `shap.TreeExplainer` additive log-odds attributions (base value `-2.3026`) |
| 8 | Policy Engine (`src/decision/policy.py`) | Risk + sensitivity + destination → decision | Configurable `ALLOW`/`MONITOR`/`ALERT`/`BLOCK` bands (`17.6 / 27.0 / 74.2`) + overrides |
| 9 | Containment & Audit (`src/decision/actions.py`) | Decision → logged status + audit hash | Simulates defensive containment with tamper-evident audit chain |

---

## 3. Datasets Used & Honest Caveats

| Dataset | Purpose | Volume | Scope / Honest Caveat |
| :--- | :--- | :--- | :--- |
| **CMU CERT `r4.2`** (+ answer keys) | Phase 4, 7, 8, 9, 10 | `15,004` user-days (`994` users; `13,640` normal / `1,364` insider) | Unified cohort with `logon`, `device`, `file`, `email`, `http`; `10:1` imbalanced; all 70 insiders |
| **`ai4privacy/pii-masking-300k`** + `sensitive_data.csv` | Phase 5 Sensitive Data AI | `10,000` balanced English rows (`2,500`/tier) | Strict regex-free ML thresholds prevent false `HIGH` alerts on benign handbooks |
| **`data/raw/darpa/darpa_tc_events.csv`** | Phase 6 standalone graph test | `29` events, `5` users (`31` nodes, `29` edges) | **Curated DARPA-TC-formatted sample; NOT the full DARPA TC corpus** |
| **Synthetic Demo & Edge Cases** | `demo_leakage_scenario.py`, policy overrides | `INSIDER_ALICE`, `NORMAL_BOB`, 6 edge cases | Deterministic end-to-end regression checks (RSA key cloud, USB payroll, OOV/empty inputs) |

---

## 4. Live Dashboard Output Screenshots

The Streamlit SOC dashboard ([`dashboard/app.py`](../dashboard/app.py)) has **4 clean, emoji-free views** with deep-link query support (`?view=overview|forensics|demo|benchmarks`). Figures 1 and 2 are real captures from the running app at `http://localhost:8501`.

### Figure 1 — Executive SOC Overview (`?view=overview`)
![Executive SOC Overview](screenshots/01_soc_overview.png)
*Shows live KPIs from `CERT r4.2` reports (`15,004` evaluated user-days, `1,803` escalated `ALERT+BLOCK`, `751` high-risk `>60%`, `5.39%` XGBoost FPR), governance-band bar chart, and deduplicated top-risk user registry (`GHL0460 99.0%`, `RAB0589 98.7%`, `WDD0366 98.7%`, ...).*

### Figure 2 — Incident Forensics & Deep-Dive Attribution (`?view=forensics`)
![Incident Forensics](screenshots/02_incident_forensics.png)
*Shows `INSIDER_ALICE` scored at `77.6%` (`BLOCK`, `RULE_CRITICAL_EGRESS_BLOCK`), multi-evidence risk breakdown bar chart, 4-stage kill-chain replay (`READ_FILE → CONNECTED_USB → FILE_COPY_STAGE → UPLOAD_TO_CLOUD`), and exact SHAP attribution narrative.*

---

## 5. Empirical Evaluation & Ablation Results

### 5.1 Phase 8 — Model Comparison (5-Fold User-Disjoint `GroupKFold`, `N = 15,004`)

| Classifier | Opt. Thr | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC | FPR (FP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | `0.25` | `0.8798` | `0.3966` | `0.6173` | `0.4829` | `0.8754` | `0.4356` | `9.39%` (`1,281`) |
| Random Forest | `0.31` | `0.9154` | `0.5273` | `0.6730` | `0.5913` | `0.9256` | `0.6393` | `6.03%` (`823`) |
| **XGBoost (Selected, `spw=1.0`)** | **`0.27`** | **`0.9232`** | **`0.5628`** | **`0.6935`** | **`0.6213`** | **`0.9335`** | **`0.6816`** | **`5.39%` (`735`)** |

### 5.2 Phase 8 — Incremental Evidence Ablation Study

| Ablation Level | Feats | Accuracy | Precision | Recall | F1-Score | PR-AUC | FPR (FP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1. Behavior only | 5 | `0.8896` | `0.4429` | `0.8328` | `0.5783` | `0.5272` | `10.48%` (`1,429`) |
| 2. Behavior + Sensitive Data | 6 | `0.8994` | `0.4669` | `0.7559` | `0.5773` | `0.5443` | `8.63%` (`1,177`) |
| 3. + Provenance Graph | 9 | `0.9043` | `0.4834` | `0.7705` | `0.5941` | `0.6311` | `8.23%` (`1,123`) |
| 4. + Temporal Correlation (RF) | 10 | `0.9154` | `0.5273` | `0.6730` | `0.5913` | `0.6393` | `6.03%` (`823`) |
| **5. Full XGBoost Fusion** | **10** | **`0.9232`** | **`0.5628`** | **`0.6935`** | **`0.6213`** | **`0.6816`** | **`5.39%` (`735`)** |

![Phase 8 Model Comparison and Ablation](screenshots/05_phase8_benchmark_ablation.png)
*Figure 3 — Model comparison (left) and monotonic ablation study (right): PR-AUC improves from `0.527` to `0.682` (`+0.1544`) as false positives fall from `1,429` to `735` (`-48.6%`).*

### 5.3 Phase 4 (Behavior AI), Phase 9 (Global SHAP) & Phase 10 (Policy Engine)
- **Phase 4 (`244,657` normal train / `3,804` user-disjoint test):** Baseline IF F1 `0.2516`, Recall `0.2172`, PR-AUC `0.3222`, FPR `3.85%` → Context-Aware F1 **`0.3621`**, Recall **`0.8801`**, PR-AUC **`0.5142`**, FPR `22.50%`.
- **Phase 9 SHAP (`15,004` samples, base `-2.3026`, `751` high-risk `≥60%`):** `usb_activity` **`39.65%`**, `historical_user_risk` **`22.74%`**, `behavior_risk` **`15.03%`**, `graph_risk` **`8.38%`**, `destination_risk` **`5.53%`**, `after_hours_activity` `3.61%`, `sensitivity_risk` `1.68%`, `external_destination` `1.64%`, `leakage_chain_score` `1.16%`, `new_device` `0.58%`.
- **Phase 10 Policy (`15,004` evals, OOF thresholds `17.6 / 27.0 / 74.2`):** **`12,698 ALLOW`**, **`503 MONITOR`**, **`1,326 ALERT / APPROVAL`**, **`477 BLOCK`** (`286` high risk, `178` after-hours USB, `13` critical egress).

![SHAP, Phase 4, and Phase 10 Results](screenshots/06_shap_phase4_policy.png)
*Figure 4 — Global SHAP share, Phase 4 Behavior AI comparison, and Phase 10 governance band counts.*

---

## 6. Sensitive Data, Provenance Graph & Temporal Chain Outputs

- **Phase 5 (`10,000` balanced rows, 5-fold OOF):** Rule Acc `40.78%` (Wt. F1 `0.3413`) → Hybrid Acc **`59.74%`** (Wt. F1 **`0.5827`**, `CRITICAL` precision **`0.8079`**, recall `0.2928`).
- **Phase 6 (curated 29-event sample):** `david_ops` `22.5% LOW`, `alice_dev` `34.0% MEDIUM`, `bob_finance` `72.5% HIGH`, `charlie_admin` `95.0% CRITICAL`, `eve_insider` `100.0% CRITICAL`.
- **Phase 7 (`15,004` `CERT r4.2` user-days):** Precision **`0.4923`**, Recall `0.0704`, Acc `0.9089`, `99` false alerts; trigger rates: `normal` **`0.73%`**, `r4.2-1` **`43.59%`**, `r4.2-3` `10.00%`, `r4.2-2` `2.19%`.

![Phase 5, 6, and 7 Outputs](screenshots/07_phase5_phase6_phase7.png)
*Figure 5 — Phase 5 Sensitive Data OOF metrics, Phase 6 user graph risks, and Phase 7 scenario trigger rates.*

### Reconstructed Attack Graph (`eve_insider`, Dual Exfiltration)
![eve_insider Provenance Graph](screenshots/08_provenance_graph_eve.png)
*Figure 6 — Actual multi-hop graph built from `data/raw/darpa/darpa_tc_events.csv` showing `Confidential_Layoffs_2026.docx` flowing to both Kingston USB and Dropbox Cloud plus external IP `162.125.64.1` (`Graph Risk: 100.0% / CRITICAL`).*

---

## 7. Real CLI Demonstration & Verification Outputs

### Figure 7 — `python demo_leakage_scenario.py` (End-to-End Trace)
![CLI Demo Output](screenshots/09_cli_demo_output.png)
*Real terminal output comparing `INSIDER_ALICE` (8 sensitivity markers, 4-stage kill chain `90.0%`, `77.6%` risk → **`BLOCK`**) vs. `NORMAL_BOB` (`4.1%` risk → **`ALLOW`**).*

### Figure 8 — Policy Suite & Architecture Integration Tests
![CLI Verification Tests](screenshots/10_cli_verification_tests.png)
*All `7/7` Phase 10 policy checks (`evaluate_policy.py --test`) and all `5/5` architecture modules (`scripts/test_pipeline.py`) passed.*

---

## 8. How to Run & Deploy

### Local Setup (Zero Retraining)
```bash
git clone https://github.com/akshad-n/Leakmind.git
cd Leakmind
python -m venv .venv
.venv\Scripts\activate          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run dashboard/app.py  # Opens http://localhost:8501
```

### Streamlit Community Cloud Deployment
- [`requirements.txt`](../requirements.txt) pins `scikit-learn==1.6.1` and `numpy>=1.24.0,<3.0.0` (commit `9c54936`) to match the Colab-serialized `saved_models/*.joblib` bundles.
- On https://share.streamlit.io, deploy `akshad-n/Leakmind`, branch `main`, main file `dashboard/app.py`, and select **Python 3.12** (not `3.14`) under **Advanced settings**.

### Known Limitations & Future Work
- **Validation error log:** `1,153` total errors in [`data/processed/validation_errors.csv`](../data/processed/validation_errors.csv) (`735 FP` across 178 users; `418 FN` across 60 users: `325 r4.2-2`, `86 r4.2-1`, `7 r4.2-3`).
- **`r4.2-2` slow job-exit insiders:** Multi-day rolling temporal correlation windows can raise `r4.2-2` detection above the current `2.19%` single-day rule trigger rate.
- **Full DARPA TC & Neo4j:** Replacing the curated 29-event sample with full DARPA TC streaming telemetry and persistent Neo4j is the primary scale-up path.
- **ONNX export:** Migrating `.joblib` models to ONNX would eliminate cross-version `scikit-learn` pickle coupling permanently.
