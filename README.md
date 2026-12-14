# FraudLink Detector

A full-stack cybersecurity web application that inspects suspicious WhatsApp messages, SMS alerts, social media messages, and web links (URLs) for common phishing and fraud warning signs using **deterministic, rule-based Python analysis**.

> **Important Honesty & Safety Notice**
> - FraudLink Detector uses **rule-based cybersecurity pattern checks**—**not** Machine Learning or AI models.
> - It **never opens, clicks, fetches, or visits** any submitted URL. All inspection happens statically on text and URL structure.
> - A **Low Risk** result only means no built-in fraud indicators matched; it **never guarantees** that a link or message is 100% safe.

---

## 1. Project Overview

**FraudLink Detector** gives everyday users and students a safe inspection desk before interacting with suspicious messages or unknown links. Users can paste a message, enter a URL, or try built-in demo samples in a modern dark-themed dashboard. The frontend sends the text safely via `fetch()` to a separate Python Flask backend API, which evaluates structural URL anomalies and social-engineering tactics and returns a risk score (`0–100`), risk level, detected indicators, and actionable safety recommendations.

---

## 2. Problem Statement

Phishing and social-engineering scams delivered via WhatsApp, SMS, and social media often trick people using urgency (*"Your bank account will be blocked in 24 hours!"*), lookalike domains (`paypa1-secure-login.xyz`), raw IP addresses, or shortened links (`bit.ly/...`). Clicking an unknown link just to "check if it's real" can expose users to credential theft, tracking, or malware downloads. Beginners need a safe, transparent tool that explains **why** a message or link looks risky without visiting the destination URL.

---

## 3. Features

- **Modern Responsive Cybersecurity Dashboard** (`frontend/index.html`, `frontend/styles.css`)
- **Suspicious URL & Message Inputs** (analyze a URL, a message, or both together)
- **Automatic URL Extraction** from pasted WhatsApp, SMS, or social media text
- **Clear Risk Levels & Verdicts:**
  - `High Risk` / `Potentially Fraudulent` (score `60–100`)
  - `Suspicious` / `Suspicious` (score `25–59`)
  - `Low Risk` / `Low Risk (No Obvious Fraud Indicators Found)` (score `0–24`)
- **Circular Risk Score Meter (`0–100`)** with a plain-English score explanation
- **Detailed Detected Indicators** categorized by severity (`high`, `medium`, `low`) and point contribution
- **Context-Aware Safety Recommendations** tailored to the detected threats
- **4 One-Click Demo Samples** that query the real Flask backend
- **Non-Clickable Inspected URLs** (displayed as plain text for user safety)
- **Live Backend Connection Indicator** (`GET /api/health`) and configurable API URL in **Backend API Settings**

---

## 4. Technologies Used

- **Frontend:** HTML5, CSS3, Vanilla JavaScript (`fetch()` API)
- **Backend:** Python 3, Flask, Flask-CORS, Gunicorn
- **Detection Engine:** Python rule-based cybersecurity analysis (`urllib.parse`, `ipaddress`, `re`)
- **Testing:** Python `unittest` + Flask test client
- **Deployment Targets:** Vercel (Frontend) + Render (Backend)
- **Version Control:** Git & GitHub

---

## 5. Project Folder Structure

```text
FraudLinkDetector/
├── backend/
│   ├── app.py              # Flask API server, CORS setup, input validation, error handlers
│   ├── detector.py         # Rule-based URL & message fraud detection engine
│   ├── requirements.txt    # Python dependencies (Flask, flask-cors, gunicorn)
│   └── test_app.py         # Automated backend unit & API tests
├── frontend/
│   ├── index.html          # Cybersecurity dashboard markup
│   ├── styles.css          # Responsive dark SOC-themed styling
│   └── app.js              # Frontend fetch() integration, loading & error handling
├── .gitignore              # Ignores venv, __pycache__, .env, OS files
└── README.md               # Project documentation
```

---

## 6. Backend Setup

1. Open a terminal (PowerShell on Windows) and navigate to the `backend` folder:
   ```powershell
   cd backend
   ```
2. Create and activate a Python virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   *(On macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate`)*
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```

---

## 7. Frontend Setup

The frontend is pure HTML, CSS, and JavaScript—no Node build step or secret keys are required.

- By default, `frontend/app.js` connects to `http://127.0.0.1:5000`.
- When pointing to a deployed Render backend, open **Backend API Settings** inside the UI and enter your Render service URL (for example `https://your-backend.onrender.com`), or update `DEFAULT_API_BASE` in `frontend/app.js`.

---

## 8. How to Run Locally

Use **two terminals** so the backend API and frontend static server run side by side:

### Terminal 1 — Start the Flask Backend
```powershell
cd backend
python app.py
```
The backend listens on `http://127.0.0.1:5000`.

### Terminal 2 — Start the Frontend Server
```powershell
cd frontend
python -m http.server 5500
```
Open your browser and go to:
```text
http://127.0.0.1:5500
```
Confirm the top-right status pill turns green (**Backend Connected**), then test a Demo Sample or paste your own message/URL.

---

## 9. API Endpoints

### `GET /api/health`
Checks whether the Flask backend is online.

**Response (`200 OK`):**
```json
{
  "status": "ok",
  "service": "FraudLink Detector Backend",
  "analysis_type": "rule-based"
}
```

### `POST /api/analyze` *(alias: `POST /api/analyze-url`)*
Analyzes a suspicious URL, a message, or both.

**Request Body (`application/json`):**
```json
{
  "url": "http://paypa1-secure-login-verify.xyz/account/update",
  "message": "URGENT: Verify your account immediately!"
}
```
*(Provide `url`, `message`, or both.)*

**Response (`200 OK`):**
```json
{
  "risk_score": 100,
  "risk_level": "High Risk",
  "verdict": "Potentially Fraudulent",
  "classification": "potentially_fraudulent",
  "explanation": "Rule-based inspection assigned a risk score of 100/100 (High Risk) because ...",
  "indicators": [
    {
      "title": "Possible brand impersonation (Paypal)",
      "category": "url",
      "severity": "high",
      "points": 35,
      "detail": "..."
    }
  ],
  "recommendations": [
    "Do NOT click or open any link in this message."
  ],
  "analyzed_urls": [
    "http://paypa1-secure-login-verify.xyz/account/update"
  ],
  "analysis_type": "rule-based",
  "disclaimer": "This analysis uses rule-based cybersecurity checks (not Machine Learning)..."
}
```

**Error Responses (`400` / `404` / `405` / `413` / `500`):**
```json
{
  "error": "Please provide a suspicious 'url', a 'message', or both.",
  "status": 400
}
```

---

## 10. Testing Instructions

Run the automated backend unit and API test suite from the project root:

```powershell
python -m unittest discover -s backend -p "test_*.py" -v
```

Check frontend JavaScript syntax (if Node.js is installed):

```powershell
node --check frontend/app.js
```

---

## 11. Screenshots

> *Add screenshots of your running dashboard here before submitting or presenting your project.*

- **Dashboard Home & Backend Connected:** *(Add screenshot `docs/dashboard-home.png`)*
- **High Risk / Potential Fraud Detection Result:** *(Add screenshot `docs/high-risk-result.png`)*
- **Low Risk / No Obvious Fraud Indicators Result:** *(Add screenshot `docs/low-risk-result.png`)*

---

## 12. Deployment Instructions

### Step A: Push Project to GitHub
```powershell
git init
git add .
git commit -m "Initial FraudLink Detector full-stack app"
git branch -M main
git remote add origin https://github.com/<your-username>/FraudLinkDetector.git
git push -u origin main
```

### Step B: Deploy Backend to Render
1. Log in to [Render](https://render.com) and click **New + -> Web Service**.
2. Connect your GitHub repository `FraudLinkDetector`.
3. Configure the service:
   - **Root Directory:** `backend`
   - **Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app`
4. *(Optional Security Hardening)* Set environment variable `CORS_ORIGINS` to your Vercel frontend URL (e.g. `https://your-app.vercel.app`) once deployed.
5. Deploy and copy your Render URL (e.g. `https://fraudlink-backend.onrender.com`).

### Step C: Deploy Frontend to Vercel
1. Update `DEFAULT_API_BASE` in `frontend/app.js` to your Render backend URL (or configure it via **Backend API Settings** in the UI) and push to GitHub.
2. Log in to [Vercel](https://vercel.com) and click **Add New... -> Project**.
3. Import your GitHub repository `FraudLinkDetector`.
4. Set **Root Directory** to `frontend` and leave the build command blank (static HTML/CSS/JS).
5. Click **Deploy** and test your live app!
