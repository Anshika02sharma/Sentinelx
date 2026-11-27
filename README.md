# SENTINELX
### Security Event Detection & Investigation Platform

SENTINELX is a Python-based security event detection and investigation platform designed to analyse security logs, identify suspicious activity, and provide evidence-backed investigation findings.

The project focuses on two security use cases: **LSASS memory access detection** and **SMB activity correlation**. It combines rule-based detection, event analysis, an investigation workflow, a FastAPI backend, and a Streamlit dashboard to make security findings easier to review and understand.

## What SENTINELX Does

Security logs can contain large amounts of activity, making it difficult to identify events that deserve investigation. SENTINELX processes structured event data and helps an analyst examine suspicious patterns with supporting evidence.

The platform provides:

- **Security event analysis:** Loads and examines structured CSV security logs.
- **LSASS detection:** Evaluates suspicious LSASS access activity using three experimental detection rules.
- **Rule comparison:** Compares detection outcomes using true positives, false positives, false negatives, true negatives, precision, recall, and F1-score.
- **SMB activity correlation:** Groups related SMB events by host and user within configurable time windows.
- **Investigation explanations:** Presents matched conditions, supporting event fields, missing evidence, and suggested investigation steps.
- **Interactive dashboard:** Displays detection results, correlations, findings, and investigation reports.
- **API integration:** Exposes analysis functionality through FastAPI and connects it with the Streamlit dashboard.
- **Report export:** Generates investigation reports in Markdown, JSON, and PDF formats, with selected event evidence available as CSV.

## How It Works

The project follows an event-analysis and investigation workflow:

1. **Data ingestion:** Security event records are loaded from the configured CSV dataset or a user-uploaded CSV file.
2. **Dataset analysis:** The records are examined to understand event distribution and relevant fields.
3. **LSASS detection:** Three experimental rules evaluate LSASS-related access patterns and identify candidate events.
4. **Rule evaluation:** Detection outcomes are compared against the dataset's ground-truth labels.
5. **SMB correlation:** SMB events are grouped using host, user, and timestamp information to identify related activity windows.
6. **Investigation:** Findings are explained using available event evidence, matched conditions, and investigation guidance.
7. **Dashboard and reporting:** Results are presented through Streamlit and can be exported in supported report formats.

## Detection Use Cases

### 1. LSASS Memory Access Detection

LSASS (Local Security Authority Subsystem Service) is a Windows process associated with authentication and security operations. Suspicious access to LSASS memory can be relevant to credential-access investigations.

SENTINELX evaluates LSASS-related event records using three experimental rules. The rules examine available access information, including granted-access values and contextual conditions.

The project compares the rules against the dataset's ground-truth labels to understand their detection behaviour.

**Observed results**

The LSASS evaluation dataset contains 32 records:

- 5 positive records
- 27 negative records

| Metric | Rule A | Rule B | Rule C |
|---|---:|---:|---:|
| True Positives | 2 | 4 | 5 |
| False Positives | 0 | 0 | 0 |
| False Negatives | 3 | 1 | 0 |
| True Negatives | 27 | 27 | 27 |
| Precision | 100% | 100% | 100% |
| Recall | 40% | 80% | 100% |
| F1-score | 57.14% | 88.89% | 100% |

**How to interpret these results**

- Rule A identifies fewer positive records and misses more labelled positives.
- Rule B provides a more balanced result in this dataset and is a useful conservative comparison baseline.
- Rule C identifies all five positive records in this evaluation sample.

These results are specific to the available dataset. Rule C's result does not establish real-world 100% detection accuracy. The positive sample is small, and further testing on independent datasets is necessary to assess generalisation and false-positive behaviour in real environments.

### 2. SMB Activity Correlation

The second use case examines SMB-related event activity and groups records using host and user information.

SENTINELX uses a configurable time window to group related events. A new activity window is created when the time gap between adjacent events exceeds the configured threshold.

The current exploratory dataset analysis identified:

- 55 SMB records
- 2 host/user groups
- 15 activity windows
- 1 candidate activity window containing 18 events

The identified candidate window is associated with host `SMB-HOST-01` and user `LAB\user-admin`.

This correlation highlights activity that may deserve further investigation. It does not independently prove malicious behaviour or establish that a system has been compromised.

## Investigation and Explainability

SENTINELX is designed to show more than a detection result.

The investigation workflow provides information that helps an analyst understand why an event or activity window was flagged.

Depending on the finding, the investigation output includes:

- Detection rule and matched conditions
- Supporting event fields and evidence
- Available contextual information
- Missing or insufficient evidence
- Corroborating activity signals
- Confidence caveats
- Recommended investigation steps

This makes the output more useful for reviewing and documenting findings instead of relying only on a detection label.

## Architecture

```mermaid
flowchart TD
    A[Security Event CSV] --> B[Data Ingestion and Validation]
    B --> C[Dataset Analysis]

    C --> D[LSASS Detection Rules]
    D --> E[Rule Evaluation and Metrics]
    E --> F[LSASS Findings]

    C --> G[SMB Activity Correlation]
    G --> H[SMB Findings]

    F --> I[Investigation and Evidence]
    H --> I

    I --> J[FastAPI Backend]
    J --> K[Streamlit Dashboard]

    K --> L[Markdown Report]
    K --> M[JSON Report]
    K --> N[PDF Report]
    K --> O[CSV Event Evidence Export]

    P[Custom CSV Upload] --> Q[Local Dashboard Analysis]
    Q --> K

    R[Automated Tests] --> J
    R --> K
```

The architecture separates detection logic, investigation processing, API functionality, and dashboard presentation.

For more detail, see:
- [Architecture Documentation](docs/architecture.md)
- [Detection Methodology](docs/detection-methodology.md)

## Technology Stack

| Area | Technologies |
|---|---|
| Programming Language | Python |
| Data Analysis | Pandas |
| Backend API | FastAPI |
| Dashboard | Streamlit |
| API Server | Uvicorn |
| Report Generation | ReportLab |
| Testing | Pytest |
| Test Client | HTTPX |
| Data Format | CSV, JSON |
| Documentation | Markdown, Mermaid |

## Project Structure

```text
SENTINELX/
├── backend/
│   ├── data/
│   │   └── attack_scenario.csv
│   ├── __init__.py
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

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- pip
- Git

### 1. Clone the repository

```bash
git clone https://github.com/Anshika02sharma/SENTINELX.git
cd SENTINELX
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

**macOS / Linux**
```bash
source venv/bin/activate
```

**Windows**
```bash
venv\Scripts\activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Running SENTINELX

The backend API and dashboard run as separate processes.

### Terminal 1: Start the FastAPI backend

From the project root:

```bash
uvicorn backend.main:app --reload
```

The API will be available at:

`http://127.0.0.1:8000`

Interactive API documentation:

`http://127.0.0.1:8000/docs`

### Terminal 2: Start the Streamlit dashboard

Open another terminal, navigate to the project root, and activate the same virtual environment.

Run:

```bash
streamlit run frontend/app.py
```

Streamlit will display the local dashboard address in the terminal.

The dashboard connects to the configured API for the default dataset. Custom CSV uploads are analysed locally by the dashboard, with local analysis available as a fallback when the API is unavailable.

## API Endpoints

The FastAPI backend exposes the following analysis and reporting routes:

| Endpoint | Purpose |
|---|---|
| `GET /` | Root endpoint |
| `GET /health` | Health check |
| `GET /api/v1/health` | API health check |
| `GET /api/v1/dataset/summary` | Dataset summary |
| `GET /api/v1/detections/lsass` | LSASS detection results |
| `GET /api/v1/correlations/smb` | SMB activity correlation |
| `GET /api/v1/investigations/report` | Investigation report data |
| `GET /api/v1/investigations/report/markdown` | Markdown report |
| `GET /api/v1/investigations/report/pdf` | PDF report |
| `GET /api/v1/detections/test` | Detection test endpoint |

The LSASS detection endpoint supports rule selection, and the SMB correlation endpoint supports a configurable time window.

## Testing and Validation

SENTINELX includes automated tests for the API, detection logic, dashboard behaviour, and investigation workflow.

Run the test suite from the project root:

```bash
python -m pytest tests/ -q
```

**Latest recorded test result: 41 passed.**

Additional validation performed:

```bash
python -m py_compile backend/main.py frontend/app.py
```

```bash
python -m pip check
```

Both checks completed successfully in the recorded project validation.

## Limitations and Scope

SENTINELX is an investigation-support and security event analysis project. It is not a production SIEM or an automated incident-response platform.

Current limitations include:

- Detection results depend on the quality and coverage of the available dataset.
- The LSASS positive sample is small, so the observed metrics should not be treated as real-world performance guarantees.
- Experimental rules require validation against independent datasets.
- SMB correlation identifies related activity patterns but does not establish malicious intent by itself.
- Confidence descriptions are explanatory and are not calibrated probabilities.
- The platform analyses available event records; it does not independently confirm endpoint compromise.
- The project does not perform host isolation, account blocking, or other automated response actions.

## Project Status

The current implementation includes LSASS rule comparison, SMB activity correlation, investigation explanations, a Streamlit dashboard, FastAPI integration, report exports, and automated tests.

The focus is on transparent detection logic, evidence-based investigation, and clear presentation of security findings.

---

**SENTINELX — From security event detection to evidence-backed investigation.**
