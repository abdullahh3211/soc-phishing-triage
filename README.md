# SOC Phishing Triage

An end-to-end automated phishing email triage pipeline combining deterministic email forensics, TF-IDF + LinearSVC ML scoring, optional VirusTotal enrichment, prompt-injection-hardened LLM second-opinion analysis, and Elasticsearch/Kibana alerting.

## Architecture

1. **Email Parser (`src/parser.py`)**
   - Parses `.eml` files (`From`, `Reply-To`, `Authentication-Results`, `Received-SPF`, HTML anchors, attachments).
   - Extracts phishing signals: SPF/DKIM/DMARC failures, cross-domain `Reply-To`, brand lookalike/typosquat domains, display-name spoofing, link-text mismatches, URL red flags (raw IP, shorteners, punycode, `user@host`), risky/double-extension attachments, and urgency language.
2. **ML Text Classifier (`src/train_ml.py`)**
   - Compares `LogisticRegression`, calibrated `LinearSVC`, and `SGDClassifier` over TF-IDF (1–2 n-grams).
   - Evaluates with **leave-one-source-out** cross-validation across email corpora (`CEAS_08`, `Enron`, `Nazario`) to avoid source-leakage inflation.
3. **Enrichment & Risk Scoring (`src/enrich.py`)**
   - Combines ML probability, optional VirusTotal URL/SHA-256 lookups (with error-safe caching), and explainable rule weights into a `0–100` risk score (`Low` / `Medium` / `High`).
4. **LLM Second-Opinion Triage (`src/llm_triage.py`)**
   - Supports local **Ollama** or any **OpenAI-compatible** API.
   - Separates trusted `evidence` from `untrusted_email` in the JSON prompt, masks recipient addresses, detects prompt-injection attempts, and drops hallucinated domains not grounded in the input.
5. **Pipeline & Kibana Dashboard (`src/pipeline.py`, `scripts/create_kibana_dashboard.py`)**
   - Synthesizes a final analyst disposition (`Confirmed threat`, `Needs analyst review`, `Likely benign`) where `High` rule priority cannot be downgraded by the LLM.
   - Indexes alerts to Elasticsearch (`phishing-triage-alerts`), saves `data/triaged_alerts.json`, and provides a 12-panel Kibana Lens dashboard (`kibana/soc_phishing_triage_dashboard.ndjson`).

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env with your Elasticsearch password and optional VT / LLM keys
```

### Train the ML Model
Place labeled CSVs (`subject`, `body`, `label` columns) in `data/` and run:
```bash
python3 src/train_ml.py
```

### Run the Triage Pipeline
Place `.eml` files in `samples/` (e.g., `samples/phishing/`, `samples/legit/`) and run:
```bash
python3 src/pipeline.py
```

### Deploy the Kibana Dashboard
With Elasticsearch and Kibana running:
```bash
python3 scripts/create_kibana_dashboard.py
```
Or import `kibana/soc_phishing_triage_dashboard.ndjson` via **Kibana → Stack Management → Saved Objects → Import**.

## Kibana Dashboard Preview

![SOC Phishing Triage — Overview KPIs and Breakdown](docs/kibana_dashboard_overview.png)

![SOC Phishing Triage — ML Distribution and Alert Queue](docs/kibana_dashboard_queue.jpg)

### Run Tests
```bash
pytest
```
