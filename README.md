# SENTINELX

### Security Event Detection & Investigation Platform

SENTINELX is a Python-based security event detection and investigation platform designed to analyze security logs, evaluate candidate detection rules, correlate related activity, and generate evidence-based investigation reports.

It combines experimental detection engineering with an interactive Streamlit dashboard and a FastAPI backend to support SOC-style security investigations.

## Key Features

- **LSASS Detection:** Implements and compares three experimental detection rules for LSASS-related process access activity (MITRE ATT&CK T1003.001).
- **SMB Activity Correlation:** Correlates SMB security events using host, user, and time-based activity windows.
- **Investigation Explanations:** Presents matched conditions, supporting event evidence, missing evidence, corroborating signals, and recommended investigation steps.
- **Interactive Dashboard:** Provides security event analysis, detection-rule comparisons, investigation findings, and report downloads through Streamlit.
- **REST API:** Exposes analysis and investigation functionality through FastAPI endpoints.
- **Report Generation:** Supports Markdown, JSON, and PDF investigation reports, along with selected event evidence CSV exports.
- **Automated Testing:** Includes tests for API routes, detection logic, investigation workflows, and dashboard functionality.

## Detection Engineering Experiments

### 1. LSASS Access Detection

The project evaluates three candidate detection rules against a labelled subset of 32 LSASS-related records.

| Rule | TP | FP | FN | TN | Precision | Recall | F1-score |
|---|---:|---:|---:|---:|---:|---:|---:|
| Rule A | 2 | 0 | 3 | 27 | 100% | 40% | 57.14% |
| Rule B | 4 | 0 | 1 | 27 | 100% | 80% | 88.89% |
| Rule C | 5 | 0 | 0 | 27 | 100% | 100% | 100% |

Rule C achieved the highest measured results within this evaluation subset. However, the small sample size creates a risk of overfitting. These results do not establish real-world detection accuracy or generalization.

### 2. SMB Activity Correlation

The SMB correlation experiment analyzes 55 records using host, user, and timestamp-based activity windows.

- 15 activity windows were identified.
- One candidate window contained 18 events.
- The candidate window was associated with host `SMB-HOST-01` and user `LAB\user-admin`.
- All 18 events in that window were labelled positive in the available dataset.

This is an exploratory correlation result, not independent proof of malicious activity.

## Dataset Overview

The current labelled dataset contains:

| Category | Records |
|---|---:|
| Total records | 1,275 |
| Positive labels | 27 |
| Negative labels | 1,248 |
| LSASS-related records | 32 |

All reported metrics are specific to the available labelled dataset and experimental rules.

## Investigation and Reporting

SENTINELX generates investigation findings that include:

- Detection-rule outcomes and matched conditions.
- Supporting event fields and evidence.
- Missing evidence and corroborating signals.
- Confidence caveats and recommended investigation steps.

Reports can be exported in:

- Markdown
- JSON
- PDF

Selected event evidence can also be exported as CSV.

## Architecture

```mermaid
flowchart TD
    A[Security Event Dataset] --> B[Python Analysis Engine]
    B --> C[LSASS Detection Rules]
    B --> D[SMB Activity Correlation]
    C --> E[Investigation Engine]
    D --> E
    E --> F[FastAPI Backend]
    F --> G[Streamlit Dashboard]
    E --> H[Investigation Reports]
    I[Custom CSV Upload] --> G
    G --> J[Local Analysis Fallback]
```

## Technology Stack

- **Language:** Python
- **Data Analysis:** Pandas
- **Backend:** FastAPI
- **Dashboard:** Streamlit
- **API:** REST API
- **Testing:** Pytest
- **Report Generation:** ReportLab
- **Version Control:** Git and GitHub

## Project Structure

```text
SENTINELX/
├── backend/
│   ├── data/
│   │   └── attack_scenario.csv
│   ├── analyze_dataset.py
│   ├── analyze_lsass.py
│   ├── compare_lsass_rules.py
│   ├── correlate_smb.py
│   ├── investigation.py
│   ├── main.py
│   ├── smb_correlation.py
│   └── test_lsass_detection.py
│
├── docs/
│   ├── architecture.md
│   └── detection-methodology.md
│
├── frontend/
│   └── app.py
│
├── tests/
│   ├── test_api.py
│   ├── test_compare_lsass_rules.py
│   ├── test_dashboard.py
│   └── test_investigation.py
│
├── requirements.txt
├── .gitignore
└── README.md
```

## Setup and Installation

### 1. Clone the repository

```bash
git clone https://github.com/Anshika02sharma/Sentinelx.git
cd Sentinelx
```

### 2. Create and activate a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the FastAPI backend

```bash
uvicorn backend.main:app --reload
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

### 5. Run the Streamlit dashboard

Open a second terminal, activate the same virtual environment, and run:

```bash
streamlit run frontend/app.py
```

The dashboard will be available at:

```text
http://localhost:8501
```

## API Endpoints

| Endpoint | Purpose |
|---|---|
| `/` | API information |
| `/health` | Health check |
| `/api/v1/health` | API health status |
| `/api/v1/dataset/summary` | Dataset summary |
| `/api/v1/detections/lsass` | LSASS detection analysis |
| `/api/v1/correlations/smb` | SMB activity correlation |
| `/api/v1/investigations/report` | Investigation report data |
| `/api/v1/investigations/report/markdown` | Markdown report |
| `/api/v1/investigations/report/pdf` | PDF report |
| `/api/v1/detections/test` | Detection test functionality |

## Running Tests

From the project root:

```bash
python -m pytest tests/ -q
```

**Latest verified local test result: 41 passed.**

The test suite covers API functionality, detection-rule evaluation, investigation logic, and dashboard behavior.

## Limitations

- Detection results depend on the available dataset and its labels.
- Experimental metrics are not independent validation of real-world performance.
- Rule C may be overfit to the small evaluation subset.
- SMB correlation identifies candidate activity and does not independently establish malicious intent.
- Investigation confidence is qualitative, not a calibrated probability.
- The platform is read-only and does not perform automated host isolation, account blocking, or incident response.
- Additional datasets and independent validation are required before production use.

## Future Improvements

- Evaluate detection rules against larger and more diverse datasets.
- Improve detection generalization and false-positive analysis.
- Expand detection coverage and event correlation.
- Strengthen investigation workflows and test coverage.

## Project Status

**Implemented experimental platform with an integrated dashboard, API, investigation reporting, and automated tests.**

SENTINELX is a hands-on cybersecurity project focused on practical security event analysis, detection engineering, and evidence-based SOC investigation workflows.
