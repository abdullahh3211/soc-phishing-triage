import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import ssl
import sys
import urllib.error
import urllib.request
from dotenv import load_dotenv
import joblib

SRC_DIR = Path(__file__).resolve().parent
BASE_DIR = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
  sys.path.insert(0, str(SRC_DIR))

load_dotenv(BASE_DIR / ".env")

from enrich import CACHE_PATH, MODEL_PATH, enrich_email, load_cache, save_cache
from llm_triage import load_llm_cache, save_llm_cache, synthesize_verdict
from parser import SAMPLES_DIR, parse_eml

ELASTIC_URL = os.getenv("ELASTIC_URL", "https://localhost:9200").rstrip("/")
ELASTIC_USER = os.getenv("ELASTIC_USER", "elastic").strip()
ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD", "").strip()
ELASTIC_INDEX = os.getenv("ELASTIC_INDEX", "phishing-triage-alerts").strip()
ELASTIC_VERIFY_SSL = (
    os.getenv("ELASTIC_VERIFY_SSL", "false").strip().lower() == "true"
)
OUTPUT_JSON_PATH = BASE_DIR / "data" / "triaged_alerts.json"


FLAGGED_VERDICTS = {"Suspicious", "Phishing"}


def assess_disposition(triage: dict, llm: dict) -> tuple[str, str]:
  """Combine the rule-based priority and the LLM opinion into one analyst-facing label."""
  priority = triage.get("priority", "Low")
  rules_flag = priority in ("Medium", "High")
  llm_ok = llm.get("status") == "ok"
  llm_flag = llm_ok and llm.get("verdict") in FLAGGED_VERDICTS

  if priority == "High":
    return "Confirmed threat", "Strong rule evidence (High priority); the LLM cannot lower it"
  if llm.get("injection_pattern_match") or llm.get("injection_attempt"):
    return "Needs analyst review", "Email text tries to instruct the LLM (possible prompt injection)"
  if rules_flag and llm_flag:
    return "Confirmed threat", "Rules and LLM both flag this email"
  if rules_flag and llm_ok:
    return "Needs analyst review", "Rules flag it but the LLM does not"
  if rules_flag:
    return "Needs analyst review", "Rules flag it; the LLM did not review it"
  if llm_flag:
    return "Needs analyst review", "LLM flags it but the rules do not"
  if llm_ok:
    return "Likely benign", "Neither the rules nor the LLM flag this email"
  return "Likely benign", "Low rule score, so the LLM was not needed"


def build_ssl_context() -> ssl.SSLContext | None:
  if not ELASTIC_URL.startswith("https://"):
    return None
  if ELASTIC_VERIFY_SSL:
    return ssl.create_default_context()
  ctx = ssl.create_default_context()
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  return ctx


def ingest_to_elastic(doc: dict, doc_id: str) -> dict:
  url = f"{ELASTIC_URL}/{ELASTIC_INDEX}/_doc/{doc_id}"
  headers = {"Content-Type": "application/json"}

  if ELASTIC_USER and ELASTIC_PASSWORD:
    token = base64.b64encode(
        f"{ELASTIC_USER}:{ELASTIC_PASSWORD}".encode("utf-8")
    ).decode("utf-8")
    headers["Authorization"] = f"Basic {token}"

  req = urllib.request.Request(
      url,
      data=json.dumps(doc).encode("utf-8"),
      headers=headers,
      method="PUT",
  )

  try:
    with urllib.request.urlopen(
        req, timeout=15, context=build_ssl_context()
    ) as resp:
      res = json.loads(resp.read().decode("utf-8"))
      return {
          "status": "indexed",
          "index": res.get("_index", ELASTIC_INDEX),
          "id": res.get("_id", doc_id),
          "result": res.get("result", "ok"),
      }
  except urllib.error.HTTPError as exc:
    err_body = exc.read().decode("utf-8", errors="replace")
    return {"status": "error", "detail": f"HTTP {exc.code}: {err_body[:300]}"}
  except Exception as exc:
    return {"status": "error", "detail": str(exc)}


def main():
  if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Trained model not found at {MODEL_PATH}. Run src/train_ml.py first."
    )

  eml_files = sorted(
      p for p in SAMPLES_DIR.rglob("*")
      if p.is_file() and p.suffix.lower() == ".eml"
  )
  if not eml_files:
    print(f"No .eml files found in {SAMPLES_DIR}")
    return

  model = joblib.load(MODEL_PATH)
  cache = load_cache()
  cache_dirty = [False]
  llm_cache = load_llm_cache()
  triaged_docs = []
  failed = []

  try:
    for path in eml_files:
      rel_path = path.relative_to(SAMPLES_DIR)
      print(f"Processing: {rel_path.as_posix()}")
      try:
        parsed = parse_eml(path)
        enriched = enrich_email(parsed, model, cache, cache_dirty)
        llm_result = synthesize_verdict(enriched, llm_cache)
        disposition, disposition_reason = assess_disposition(enriched["triage"], llm_result)
        enriched["triage"] = {**enriched["triage"], "disposition": disposition,
                              "disposition_reason": disposition_reason}

        alert_doc = {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "event": {
                "kind": "alert",
                "category": ["email"],
                "module": "soc_phishing_triage",
            },
            **enriched,
            "dataset": rel_path.parts[0] if len(rel_path.parts) > 1 else "root",
            "llm_triage": llm_result,
        }

        doc_id = hashlib.sha256(rel_path.as_posix().encode("utf-8")).hexdigest()[:24]
        es_status = ingest_to_elastic(alert_doc, doc_id)
        alert_doc["elastic_ingestion"] = es_status
        triaged_docs.append(alert_doc)

        print(
            f"  -> ML Prob: {enriched['ml_scoring']['phishing_probability']} | "
            f"Risk: {enriched['triage']['risk_score']} ({enriched['triage']['priority']}) | "
            f"LLM: {llm_result.get('verdict', 'N/A')} [{llm_result.get('status')}] | "
            f"{disposition} | "
            f"Elastic: {es_status['status']}"
        )
      except Exception as exc:
        print(f"  -> FAILED, skipped: {type(exc).__name__}: {exc}")
        failed.append(rel_path.as_posix())

    print(f"\nProcessed {len(triaged_docs)} emails, failed {len(failed)}")
    summary = {}
    for doc in triaged_docs:
      row = summary.setdefault(doc["dataset"], {})
      key = doc["triage"]["disposition"]
      row[key] = row.get(key, 0) + 1
    for name, counts in sorted(summary.items()):
      print(f"  {name:10} " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
  finally:
    # Runs even if you press Ctrl+C, so finished work is never lost
    if cache_dirty[0]:
      save_cache(cache)
    save_llm_cache(llm_cache)
    OUTPUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON_PATH.write_text(
        json.dumps(triaged_docs, indent=2), encoding="utf-8"
    )
    print(f"\nSaved pipeline output ({len(triaged_docs)} emails) to {OUTPUT_JSON_PATH}")


if __name__ == "__main__":
  main()