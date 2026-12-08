from pipeline import assess_disposition


def test_high_priority_cannot_be_downgraded_by_llm():
  disp, _ = assess_disposition(
      {"priority": "High"},
      {"status": "ok", "verdict": "Benign"},
  )
  assert disp == "Confirmed threat"


def test_prompt_injection_routes_to_analyst_review():
  disp, _ = assess_disposition(
      {"priority": "Low"},
      {"status": "ok", "verdict": "Benign", "injection_pattern_match": True},
  )
  assert disp == "Needs analyst review"


def test_rules_and_llm_agreement():
  disp, _ = assess_disposition(
      {"priority": "Medium"},
      {"status": "ok", "verdict": "Phishing"},
  )
  assert disp == "Confirmed threat"

  disp2, _ = assess_disposition(
      {"priority": "Low"},
      {"status": "ok", "verdict": "Benign"},
  )
  assert disp2 == "Likely benign"
