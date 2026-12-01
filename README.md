# VICE DORK STUDIO — Web Panel for Advanced Google Dorking

> **Project 6: Web Panel for Advanced Google Dorking**  
> **Category:** OSINT / Search-Based Reconnaissance  
> **Program:** TSN Security Internship Program  
> **Aesthetic:** Midnight Indigo & Vice Magenta Glassmorphic Studio

A production-ready educational OSINT web panel built with **Python/Flask**, **SQLite**, and a responsive vanilla **HTML/CSS/JS** frontend. It empowers security students to construct accurately escaped Google dork queries through structured UI fields, browse a 24-template exposure-awareness library, inspect live security hygiene notes, leverage an educational AI OSINT Advisor, and maintain a persistent per-student audit history.

---

## Key Features

- **Structured Form-Based Dork Builder:** Dedicated UI controls for `site:`, `-site:`, `filetype:` (quick pills + custom extensions), `intitle:`, `inurl:`, `intext:`, exact phrases (`"..."`), date ranges (`after:` / `before:`), exclusions (`-`), and boolean `OR`/`AND` modes with automatic escaping and syntax validation.
- **Categorized Dork Template Library:** 24 curated templates across 7 security categories (Exposed Documents, Login & Admin Panels, Open Directories, Config & Env Files, Database & Backups, Logs/Errors/Debug, Cloud & Subdomain Audits), each with *"What This Reveals"*, *"Why It Matters"*, and *"Defensive Remediation"*.
- **One-Click Execution & Optional Google CSE API:** Open directly in Google, copy escaped syntax to clipboard, or execute inline via the optional Google Custom Search JSON API.
- **Saved Student Query History:** Full student authentication (Register / Login / Instant Demo Intern Login), persistent SQLite audit log, star/bookmark, editable notes, reload-to-builder, and one-click CSV/JSON export.
- **Educational AI OSINT Advisor:** Translates plain-language learning goals (e.g., *"exposed backup files"*) into safe educational operator patterns and explains why a dork indicates misconfiguration—working out-of-the-box via a built-in Local OSINT Knowledge Engine with optional live **Gemini** or **OpenAI** API upgrades.
- **Responsible OSINT Framing:** Built-in Scope Authorization Charter, Signed Scope Note tracker, and domain guardrails reminding students to assess only owned or authorized systems.

---

## Project Deliverables Included

1. **Source Code & Deployment Configs:** `app.py`, `query_engine.py`, `templates_data.py`, `ai_advisor.py`, `templates/`, `static/`, `render.yaml`, `Procfile`, `requirements.txt`, `tests/test_app.py`.
2. **Dork Template Library Document:** [`docs/DORK_TEMPLATE_LIBRARY.md`](docs/DORK_TEMPLATE_LIBRARY.md)
3. **Responsible OSINT & Google Dork Usage Write-up:** [`docs/RESPONSIBLE_OSINT_GUIDE.md`](docs/RESPONSIBLE_OSINT_GUIDE.md)

---

## Local Setup (2 Minutes)

```bash
# 1. Unzip and enter the project directory
cd vice-dork-osint-panel

# 2. Create and activate a virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS / Linux:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) Copy environment template
cp .env.example .env

# 5. Run the application
python app.py
```

Open **http://127.0.0.1:5000** in your browser.  
Use the **Instant Demo Intern Login** (`intern@tsnsecurity.edu` / `TSNIntern2026!`) or register a new student account.

---

## Deploying to GitHub & Render (Zero-Friction)

### Step 1: Push to GitHub
```bash
git init
git add .
git commit -m "Initial commit: VICE DORK OSINT Studio (Project 6)"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo-name>.git
git push -u origin main
```

### Step 2: Deploy on Render
**Option A — Automatic Blueprint (Recommended):**
1. Log in to [Render Dashboard](https://dashboard.render.com/).
2. Click **New +** &rarr; **Blueprint**.
3. Connect your GitHub repository. Render automatically detects `render.yaml`, sets Python 3.11.9, installs `requirements.txt`, generates a secure `SECRET_KEY`, and launches Gunicorn!

**Option B — Manual Web Service:**
1. Click **New +** &rarr; **Web Service** and select your GitHub repository.
2. **Runtime:** `Python 3`
3. **Build Command:** `pip install -r requirements.txt`
4. **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4`
5. Add environment variable `SECRET_KEY` (any random string) and click **Create Web Service**.

### Optional API Keys (Render &rarr; Environment)
The panel works **100% out of the box with zero API keys**. To unlock optional live integrations, add any of these in Render's Environment tab:

| Variable | Purpose |
| :--- | :--- |
| `GOOGLE_CSE_API_KEY` & `GOOGLE_CSE_CX` | Enables inline results inside the **Custom Search API** modal |
| `GEMINI_API_KEY` | Upgrades the **AI OSINT Advisor** from local engine to live Google Gemini |
| `OPENAI_API_KEY` | Upgrades the **AI OSINT Advisor** from local engine to live OpenAI |

---

## Running Automated Tests

```bash
python -m unittest discover -s tests -v
```
