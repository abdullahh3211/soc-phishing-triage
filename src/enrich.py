"""Enrich a parsed email with ML score, VirusTotal results and an explainable risk score."""
import base64
import json
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.request

from dotenv import load_dotenv
import joblib

try:
  from parser import SAMPLES_DIR, parse_eml
except ImportError:
  from src.parser import SAMPLES_DIR, parse_eml

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

MODEL_PATH = BASE_DIR / "models" / "model.pkl"
CACHE_PATH = BASE_DIR / "data" / "vt_cache.json"

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
VT_SLEEP_SECONDS = float(os.getenv("VT_SLEEP_SECONDS", "16"))
MAX_URLS_PER_EMAIL = int(os.getenv("VT_MAX_URLS", "5"))

# Priority thresholds on the 0-100 risk score.
HIGH_THRESHOLD = int(os.getenv("RISK_HIGH", "60"))
MEDIUM_THRESHOLD = int(os.getenv("RISK_MEDIUM", "20"))


def load_cache() -> dict:
  if CACHE_PATH.exists():
    try:
      return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    except Exception:
      return {}
  return {}


def save_cache(cache: dict) -> None:
  CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
  CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")


MAX_ML_CHARS = 20000


def sanitize_for_ml(text: str) -> str:
  """Strip CSS-like {...} blocks and cap length so scoring stays fast.

  The old pattern re-scanned the text from every start position, which took over a
  minute on a 200,000-character email. Only the start of an email is needed here.
  """
  text = text[:MAX_ML_CHARS]
  no_css = re.sub(r"\{[^{}]*\}", " ", text)
  return " ".join(no_css.split())


def vt_request(endpoint: str, api_key: str) -> dict | None:
  url = f"https://www.virustotal.com/api/v3/{endpoint}"
  req = urllib.request.Request(
      url, headers={"x-apikey": api_key, "Accept": "application/json"},
      method="GET")
  try:
    with urllib.request.urlopen(req, timeout=15) as resp:
      return json.loads(resp.read().decode("utf-8"))
  except urllib.error.HTTPError as exc:
    if exc.code == 404:
      return {"not_found": True}
    return {"error": f"HTTP {exc.code}"}
  except Exception as exc:
    return {"error": str(exc)}


def summarize_vt_stats(payload: dict | None) -> dict:
  if not payload:
    return {"status": "skipped", "malicious": 0, "suspicious": 0}
  if "error" in payload:
    return {"status": "error", "detail": payload["error"],
            "malicious": 0, "suspicious": 0}
  if payload.get("not_found"):
    return {"status": "not_found", "malicious": 0, "suspicious": 0}
  stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
  return {
      "status": "ok",
      "malicious": int(stats.get("malicious", 0)),
      "suspicious": int(stats.get("suspicious", 0)),
      "harmless": int(stats.get("harmless", 0)),
      "undetected": int(stats.get("undetected", 0)),
  }


def vt_lookup(kind: str, key: str, endpoint: str, cache: dict,
              cache_dirty: list[bool]) -> dict:
  cache_key = f"{kind}:{key}"
  result = cache.get(cache_key)
  if result is None:
    result = vt_request(endpoint, VT_API_KEY)
    # Never cache errors (e.g. rate limits) so they are retried next run
    if result and "error" not in result:
      cache[cache_key] = result
      cache_dirty[0] = True
      time.sleep(VT_SLEEP_SECONDS)
    elif result and result.get("error") == "HTTP 429":
      time.sleep(VT_SLEEP_SECONDS)
  return summarize_vt_stats(result)


def score_email(signals: dict, indicators: dict, ml_prob: float,
                vt_malicious: int, vt_suspicious: int) -> tuple[int, list[dict]]:
  """Add up rule points. Every point is recorded with a reason an analyst can read."""
  hits = []

  def add(rule: str, points: int, detail: str):
    hits.append({"rule": rule, "points": points, "detail": detail})

  if vt_malicious > 0:
    add("virustotal_malicious", 60, f"{vt_malicious} engines flag a link or file as malicious")
  elif vt_suspicious > 0:
    add("virustotal_suspicious", 30, f"{vt_suspicious} engines flag a link or file as suspicious")

  if signals.get("spf_fail") or signals.get("dkim_fail") or signals.get("dmarc_fail"):
    failed = [k.split("_")[0].upper() for k in ("spf_fail", "dkim_fail", "dmarc_fail")
              if signals.get(k)]
    add("auth_failure", 25, "failed " + "/".join(failed))

  lookalikes = indicators.get("lookalike_domains", [])
  if lookalikes:
    first = lookalikes[0]
    add("lookalike_domain", 35,
        f"{first['domain']} imitates {first['brand']} ({first['kind']}, in {first['where']})")
  if indicators.get("display_name_spoof"):
    add("display_name_spoof", 25,
        f"display name claims {indicators['display_name_spoof']} but sender domain differs")
  if signals.get("brand_link_mismatch_count", 0) > 0:
    m = indicators["link_mismatches"][0]
    add("brand_link_mismatch", 25, f"link shows {m['shown']} but goes to {m['goes_to']}")
  elif signals.get("link_text_mismatch_count", 0) > 0:
    add("link_text_mismatch", 5, "visible link text differs from the real destination")

  if signals.get("suspicious_url_count", 0) > 0:
    flags = ", ".join(u["flag"] for u in indicators["suspicious_urls"])
    add("suspicious_url", 20, flags)
  if signals.get("risky_attachment_count", 0) > 0:
    add("risky_attachment", 30, ", ".join(indicators["risky_attachments"][:3]))
  elif signals.get("attachment_count", 0) > 0:
    add("attachment_present", 5, "email has an attachment")

  if signals.get("cross_domain_reply_to"):
    add("cross_domain_reply_to", 10, "Reply-To is on a different domain than From")
  if signals.get("urgency_term_count", 0) >= 2:
    add("urgency_language", 10, ", ".join(indicators["urgency_terms"][:4]))

  # The text model generalises poorly across sources, so it only supports other evidence.
  if ml_prob >= 0.95:
    add("ml_very_high", 20, f"text model probability {ml_prob:.2f}")
  elif ml_prob >= 0.85:
    add("ml_high", 15, f"text model probability {ml_prob:.2f}")
  elif ml_prob >= 0.60:
    add("ml_elevated", 8, f"text model probability {ml_prob:.2f}")

  return min(sum(h["points"] for h in hits), 100), hits


def enrich_email(parsed: dict, model, cache: dict, cache_dirty: list[bool]) -> dict:
  clean_body = sanitize_for_ml(parsed.get("body_text", ""))
  ml_input = f"{parsed.get('subject', '')} {clean_body}".strip()
  ml_prob = float(model.predict_proba([ml_input])[0][1])

  vt_urls, vt_hashes = [], []
  total_malicious = total_suspicious = 0
  if VT_API_KEY:
    for url in parsed.get("urls", [])[:MAX_URLS_PER_EMAIL]:
      url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").rstrip("=")
      summary = vt_lookup("url", url_id, f"urls/{url_id}", cache, cache_dirty)
      total_malicious += summary.get("malicious", 0)
      total_suspicious += summary.get("suspicious", 0)
      vt_urls.append({"url": url, **summary})
    for att in parsed.get("attachments", []):
      sha256 = att.get("sha256", "")
      if not sha256:
        continue
      summary = vt_lookup("file", sha256, f"files/{sha256}", cache, cache_dirty)
      total_malicious += summary.get("malicious", 0)
      total_suspicious += summary.get("suspicious", 0)
      vt_hashes.append({"filename": att.get("filename", "unknown"),
                        "sha256": sha256, **summary})

  risk_score, hits = score_email(
      parsed.get("signals", {}), parsed.get("indicators", {}), ml_prob,
      total_malicious, total_suspicious)

  if risk_score >= HIGH_THRESHOLD or total_malicious > 0:
    priority = "High"
  elif risk_score >= MEDIUM_THRESHOLD:
    priority = "Medium"
  else:
    priority = "Low"

  return {
      **{k: v for k, v in parsed.items() if k != "body_text"},
      "ml_scoring": {
          "phishing_probability": round(ml_prob, 4),
          "predicted_label": int(ml_prob >= 0.5),
          "model_file": str(MODEL_PATH.relative_to(BASE_DIR)),
      },
      "threat_intel": {
          "virustotal_enabled": bool(VT_API_KEY),
          "total_malicious_hits": total_malicious,
          "total_suspicious_hits": total_suspicious,
          "urls": vt_urls,
          "attachments": vt_hashes,
      },
      "triage": {
          "risk_score": risk_score,
          "priority": priority,
          "rule_hits": [h["rule"] for h in hits],
          "reasons": [f"{h['rule']} (+{h['points']}): {h['detail']}" for h in hits],
      },
  }


def main():
  if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Trained model not found at {MODEL_PATH}. Run src/train_ml.py first.")
  model = joblib.load(MODEL_PATH)
  cache, cache_dirty = load_cache(), [False]
  if not VT_API_KEY:
    print("VT_API_KEY not set - running ML + rules only (skipping VirusTotal).")
  eml_files = sorted(p for p in SAMPLES_DIR.rglob("*") if p.suffix.lower() == ".eml")
  if not eml_files:
    print(f"No .eml files found in {SAMPLES_DIR}")
    return
  try:
    for path in eml_files:
      enriched = enrich_email(parse_eml(path), model, cache, cache_dirty)
      print(json.dumps(enriched, indent=2))
      print("-" * 60)
  finally:
    if cache_dirty[0]:
      save_cache(cache)
      print(f"Saved VirusTotal cache to {CACHE_PATH}")


if __name__ == "__main__":
  main()