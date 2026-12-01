# AI Ransomware Early Warning System (EWS)

Endpoint-level behavioral telemetry, anomaly detection, and bounded containment system built for isolated Windows/Linux VM evaluation.

## Repository Structure
- `cybersecurity/` — Deterministic lab seeder, Win32-buffered telemetry collector, benign workload generator, multi-variant ransomware simulator, 15-run dataset pipeline, bounded response toolkit, and MITRE ATT&CK Markdown playbooks.
- `ml_genai/` — Rolling-window feature extractor, Random Forest baseline trainer/predictor, and interface stubs for Transformer/LSTM detectors and RAG analyst.
- `backend/` — FastAPI + WebSocket bridge (`server.py`) and real-time live collector-to-detector daemon (`live_agent.py`).
- `frontend/` — Dashboard UI (`index.html`) for live risk-score monitoring and human-in-the-loop containment approval.

## Quickstart (Windows 10 VM)
```powershell
py -m pip install -r requirements.txt

# 1. Generate the 15-run labeled dataset inside C:\LabSandbox\traces
py cybersecurity/run_pipeline.py

# 2. Extract rolling-window features & train baseline classifier
py ml_genai/feature_extractor.py
py ml_genai/train_model.py

# 3. Start API/Dashboard server & live monitoring agent
uvicorn backend.server:app --host 127.0.0.1 --port 8000
py backend/live_agent.py
```
