from enrich import sanitize_for_ml, score_email, summarize_vt_stats


def test_sanitize_for_ml_strips_css_and_caps_length():
  raw = "Hello body {color: red; font-size: 12px;} world"
  assert sanitize_for_ml(raw) == "Hello body world"

  long_text = "a" * 25000
  assert len(sanitize_for_ml(long_text)) == 20000


def test_summarize_vt_stats():
  assert summarize_vt_stats(None)["status"] == "skipped"
  assert summarize_vt_stats({"not_found": True})["status"] == "not_found"
  assert summarize_vt_stats({"error": "HTTP 429"})["status"] == "error"
  ok = summarize_vt_stats(
      {"data": {"attributes": {"last_analysis_stats": {"malicious": 4, "suspicious": 1}}}}
  )
  assert ok["status"] == "ok"
  assert ok["malicious"] == 4
  assert ok["suspicious"] == 1


def test_score_email_caps_at_100_and_records_reasons():
  signals = {
      "spf_fail": True,
      "dkim_fail": False,
      "dmarc_fail": False,
      "brand_link_mismatch_count": 1,
      "suspicious_url_count": 1,
      "risky_attachment_count": 1,
      "cross_domain_reply_to": True,
      "urgency_term_count": 2,
  }
  indicators = {
      "lookalike_domains": [{"domain": "paypa1.com", "brand": "paypal", "kind": "typosquat", "where": "link"}],
      "display_name_spoof": "paypal",
      "link_mismatches": [{"shown": "paypal.com", "goes_to": "evil.com"}],
      "suspicious_urls": [{"flag": "raw IP address", "domains": ["1.2.3.4"]}],
      "risky_attachments": ["invoice.pdf.exe"],
      "urgency_terms": ["urgent", "verify your"],
  }
  score, hits = score_email(signals, indicators, ml_prob=0.97, vt_malicious=3, vt_suspicious=0)
  assert score == 100
  rules = {h["rule"] for h in hits}
  assert {"virustotal_malicious", "auth_failure", "lookalike_domain", "ml_very_high"} <= rules
