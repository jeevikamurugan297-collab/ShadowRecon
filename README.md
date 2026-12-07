# ShadowRecon

**Attack Surface & Exposed Secrets Visualizer** built with Python, FastAPI, and SQLite.

## Features
- **HTTP Security Header Check:** Inspects response headers on a target URL for missing defensive headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`).
- **Secret Pattern Detection:** Scans pasted configuration or code snippets for common exposed credential patterns (such as API keys, tokens, and hardcoded secrets) with remediation steps.
- **Risk Scoring & Visual Breakdown:** Computes a `0–100` risk score, assigns an overall severity badge, and displays a severity distribution bar.
- **Persistent Scan History:** Stores past scans in SQLite (`shadowrecon.db`, ignored via `.gitignore`).

## Run Locally
```bash
pip install -r requirements.txt
uvicorn app:app --reload --port 8082