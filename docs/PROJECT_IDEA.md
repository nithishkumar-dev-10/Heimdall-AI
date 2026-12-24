# AI Ransomware Early Warning System

**Project Idea Submission**

An endpoint early-warning system that detects ransomware behaviour within seconds, explains the incident with a grounded AI analyst, and lets a human approve containment.

**Team:** Nithish (ML & GenAI) | Cybersecurity teammate (lab, telemetry, simulator) | Frontend teammate (dashboard)

## 1. Problem Statement

Most ransomware defences react after files are already encrypted, and signature-based tools miss new or modified variants. Organisations need a system that:

- detects ransomware behaviour in the first seconds, before most files are lost
- catches unseen variants without relying on known signatures or attack labels
- explains the incident in plain language and lets a human approve containment

## 2. What the AI Solves, and the Concept Used

| # | Problem | AI solution | Concept used | Proof (metric) |
|---|---|---|---|---|
| 1 | Unseen ransomware has no signature or labelled data | Transformer trained only on normal behaviour; high "surprise" = suspicious | Sequence modelling, next-event prediction, self-supervised learning, anomaly detection via prediction loss | Detection on held-out variants |
| 2 | Need a trustworthy comparison, not just a fancy model | XGBoost on hand-built window features; LSTM baseline | Supervised learning, feature engineering, gradient-boosted trees, recurrent sequence models | Transformer vs XGBoost vs LSTM |
| 3 | Must catch attacks early, not after files are lost | Lightweight sliding-window scoring in milliseconds | Streaming inference, windowing | Time-to-detect, files lost before detection |
| 4 | Normal activity (zip, backup, big copy) looks like an attack | Threshold set from benign data at a target false-positive rate | Threshold calibration, ROC / precision-recall tradeoff | False-positive rate on benign workloads |
| 5 | Little real attack data, and risk of fooling ourselves | Synthetic trace generator; train/test split by run | Simulation, data augmentation, leakage prevention (group split) | Held-out variants written independently by the cyber teammate |
| 6 | Analysts can't read raw scores | LLM analyst gives summary, technique, severity and action, grounded in MITRE ATT&CK | RAG (embeddings + vector search), grounded generation | Technique-mapping accuracy vs gold labels |
| 7 | LLM output must be machine-usable and safe | Fixed JSON schema, validated every time | Structured outputs, Pydantic validation | Invalid-output rate |
| 8 | Attacker-controlled filenames can poison the LLM prompt | Input sanitisation plus adversarial tests | Prompt-injection defence | Injection test pass rate |
| 9 | Endpoint telemetry is sensitive; cloud APIs add cost and latency | Small open model fine-tuned to emit the incident schema, served locally | LoRA/QLoRA parameter-efficient fine-tuning, local inference | Gemini vs base vs fine-tuned: accuracy, validity, latency |
| 10 | Automated containment is risky | System proposes, human approves, every action logged | Human-in-the-loop design | Audit log |

## 3. System Overview

| Stage | What happens | Owner |
|---|---|---|
| 1. Capture | Collector in an isolated VM records file/process events with entropy and canary hits | Cyber |
| 2. Tokenise | Events become tokens, grouped into sliding windows | Nithish |
| 3. Detect | Transformer scores each window by surprise; XGBoost and LSTM run alongside | Nithish |
| 4. Explain | On high score, retrieval-grounded LLM analyst returns a structured report | Nithish |
| 5. Approve | Operator approves or denies the proposed action on the dashboard | Frontend |
| 6. Contain | Snapshot files, suspend or kill the suspect process | Cyber |

## 4. Team Modules

### 4.1 ML and GenAI (Owner: Nithish)

| Component | Problem solved | Concept | Tech |
|---|---|---|---|
| Tokeniser and windows | Turns raw events into model input | Event vocabulary, sliding windows, split by run | Python, pandas, numpy |
| Synthetic trace generator | Not enough varied data | Simulation, augmentation | Python |
| XGBoost baseline | Fair comparison, fast and explainable | Feature engineering, boosted trees | scikit-learn, XGBoost |
| Transformer detector | Catch unseen variants without labels | Next-event prediction, surprise score | PyTorch |
| LSTM baseline and ablations | Show why the transformer was chosen | Recurrent models, ablation study | PyTorch |
| Threshold calibration | Control false alarms | Target-FPR thresholding | Python |
| LLM analyst (cloud) | Plain-language, grounded explanation | RAG, structured outputs | Gemini API, ChromaDB/FAISS, sentence-transformers, Pydantic |
| Injection defence | Poisoned filenames in prompts | Sanitisation, adversarial testing | Python |
| Local fine-tuned analyst | Privacy, cost, latency | LoRA/QLoRA, local inference | Ollama, PEFT, Hugging Face |
| Analyst evaluation | Prove the AI is correct, not just fluent | Three-way model comparison | Python |
| APIs and deployment | Serve scores, analysis, approvals, live stream | REST + WebSocket, containerisation | FastAPI, Docker / docker-compose |
| Detection evaluation | Prove the core claim | Held-out testing, baselines | Python, matplotlib |

### 4.2 Cybersecurity (Owner: Cyber teammate)

| Component | Description | Tech |
|---|---|---|
| Isolated lab | Resettable VM with fake documents, images, spreadsheets | VirtualBox / VMware |
| Benign workload generator | Zip, backup, large copy, install, editing, photo import | Python |
| Safe behaviour simulator | Imitates ransomware on fake files only: fast, slow, partial, multi-process variants; no spreading or network | Python |
| Held-out variants | Written independently, used only for testing | Python |
| Telemetry collector | Events with operation type, extension change, size, entropy, canary flag | watchdog / Sysmon, psutil |
| Canary files | Decoys that give a high-confidence signal | Python |
| Response toolkit | Snapshot, suspend, kill, simulated block, all logged | psutil, shutil |
| Knowledge base | MITRE ATT&CK mapping and playbooks | Markdown |
| Gold labels | Independent incident descriptions with correct technique labels | Markdown / JSON |

### 4.3 Frontend (Owner: Frontend teammate)

Live risk-score graph, incident panel, approve/deny controls, demo trigger.

## 5. Pipelines

| Pipeline | Flow |
|---|---|
| Cybersecurity | Reset VM -> run benign or simulator variant -> record events -> label attack start -> repeat -> deliver dataset; live mode streams events and runs approved actions |
| ML and GenAI | Tokenise and window -> train XGBoost, LSTM, transformer -> calibrate -> serve scores -> on alert, retrieve context and run analyst (cloud or local) -> propose action |
| Combined | Collector -> tokeniser -> transformer score -> (if high) analyst -> dashboard -> human approval -> response toolkit -> outcome |

## 6. Metrics

Time-to-detect · files lost before detection · false-positive rate on normal workloads · detection on held-out variants · transformer vs LSTM vs XGBoost · analyst technique-mapping accuracy · invalid-output rate · injection test pass rate · Gemini vs fine-tuned local model (accuracy, latency). If a component does not beat its baseline, we report that honestly.

## 7. Safety and Limitations

- The simulator is a behaviour generator, not malware: isolated VM, fake files, one hard-coded folder, no spreading, persistence or network calls.
- Containment needs human approval and is fully logged. The LLM never decides detection.
- All attack data is simulated, so results show performance on simulated variants only. Small-scale dataset; indicative, not production benchmarks.

## 8. Build Order

1. Schema, synthetic traces, windows, split by run
2. XGBoost, then transformer, then core eval (Checkpoint A: resume-ready)
3. RAG analyst, validation, injection tests, analyst eval (Checkpoint B)
4. APIs, Docker, dashboard integration
5. Local model plus LoRA fine-tune, three-way comparison
6. LSTM, ablations, calibration polish (cut first if short on time)

## 9. Demo Plan

Start the simulator; the risk score spikes within seconds; the analyst shows the explanation and technique; the operator approves containment; the final view shows time-to-detect, files affected, model comparison, and cloud vs local analyst.

## 10. Tech Stack

Python, pandas, numpy, scikit-learn, XGBoost, PyTorch, Gemini API, ChromaDB/FAISS, sentence-transformers, Pydantic, Ollama, PEFT/LoRA, FastAPI, WebSocket, Docker, watchdog/Sysmon, psutil, VirtualBox/VMware, matplotlib
