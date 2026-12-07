# SentraShield AI: Cyber Threat Detection & Prevention

A modular, full-stack & machine learning Cyber Threat Detection and Prevention prototype featuring:
- **Explainable ML URL Scanner** (`ml_pipeline/`): Extracts 20 lexical, structural, query-string, and Shannon-entropy features; benchmarks **Logistic Regression**, **Random Forest**, and **XGBoost**; and surfaces per-prediction **SHAP** feature explanations.
- **FastAPI Backend & RBAC** (`backend/`): JWT authentication with `bcrypt` password hashing, role-based access control (`admin`, `analyst`, `viewer`), and SQLAlchemy ORM across 8 security tables with **PostgreSQL** support and automatic **SQLite** fallback.
- **Threat Correlation & Dynamic Risk Engine** (`backend/services/`): Groups security events (`phishing_message`, `malicious_url`, `suspicious_login`, `unusual_transaction`) sharing the same `user_id` within a configurable 30-minute window, links shared indicators (domains/IPs), and scores risk from `0.00` to `1.00`:
  - `0.00 – 0.25` (**Low**) → `Allow`
  - `0.26 – 0.50` (**Medium**) → `Monitor / Warning`
  - `0.51 – 0.75` (**High**) → `Flag / Investigate`
  - `0.76 – 1.00` (**Critical**) → `Block`
- **Dark-Mode SOC Dashboard** (`frontend/`): React (Vite) + Tailwind CSS + Recharts interface with KPI cards, Live URL Scanner & Risk Gauge, SHAP contribution bars, Threat Distribution / Risk Overview / 7-Day Trend charts, Correlated Attack Chains, System Activity Log, and a **Simulate Multi-Stage Attack** button.

---

## Project Structure

```text
SentraShield/
├── README.md
├── ml_pipeline/          # Feature extraction, dataset loader, training & SHAP predictor
├── backend/              # FastAPI app, SQLAlchemy models, JWT/RBAC, correlation & risk engines
└── frontend/             # Vite + React + Tailwind + Recharts dark-mode SOC dashboard
```

---

## Prerequisites

- **Python** 3.10+ (tested on Python 3.13)
- **Node.js** 18+ and **npm**
- *(Optional)* **PostgreSQL** — if PostgreSQL is not running locally, the backend automatically falls back to a local SQLite database (`sentrashield.db`).

---

## 1. Environment & Dependency Setup

### Backend & ML Python Environment (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
```

*(macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate && pip install -r backend/requirements.txt`)*

### Optional PostgreSQL Configuration

Copy `backend\.env.example` to `backend\.env` and adjust `DATABASE_URL` if using PostgreSQL:

```env
DATABASE_URL=postgresql+psycopg2://postgres:postgres@localhost:5432/sentrashield
FORCE_SQLITE=false
```

If PostgreSQL is unreachable, SentraShield logs a warning and starts immediately using SQLite.

---

## 2. Run the ML Training Script

Train and compare **Logistic Regression**, **Random Forest**, and **XGBoost**, log Accuracy/Precision/Recall/F1/ROC-AUC, and save the best model + SHAP metadata to `ml_pipeline/artifacts/`:

```powershell
python -m ml_pipeline.train
```

To train on your own real CSV dataset (containing `url` and `label` columns where `0 = benign`, `1 = malicious`):

```powershell
python -m ml_pipeline.train --csv-path path\to\your_urls.csv
```

---

## 3. Start the FastAPI Backend Server

From the repository root (`SentraShield/`):

```powershell
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
```

- Interactive Swagger API Docs: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/api/health`

On first startup, the backend automatically creates database tables, loads the trained ML model, syncs model comparison metrics, and seeds baseline SOC telemetry + demo RBAC accounts.

---

## 4. Launch the Vite Frontend

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the dashboard at: **`http://localhost:5173`**

### Demo Accounts (Seeded Automatically)

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `Admin@123` | Full access (scan, ingest, simulate, triage) |
| **Analyst** | `analyst` | `Analyst@123` | Scan URLs, ingest events, simulate attacks, triage |
| **Viewer** | `viewer` | `Viewer@123` | Read-only dashboard & metrics |

---

## 5. Running Automated Backend Tests

```powershell
pytest backend\tests -v
```
