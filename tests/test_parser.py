from pathlib import Path
from parser import (
    brand_lookalikes,
    extract_domain,
    parse_eml,
    root_domain,
    url_red_flags,
)


def test_extract_domain_and_root_domain():
  assert extract_domain("Alice <alice@sub.example.com>") == "sub.example.com"
  assert extract_domain("https://login.paypal.com/auth") == "login.paypal.com"
  assert root_domain("login.paypal.com") == "paypal.com"
  assert root_domain("mail.company.co.uk") == "company.co.uk"


def test_brand_lookalikes_detects_spoofs_and_ignores_legit():
  assert brand_lookalikes("login.microsoft.com") == []

  homoglyph = brand_lookalikes("micr0s0ft-support.com")
  assert any(h["brand"] == "microsoft" and h["kind"] == "character substitution" for h in homoglyph)

  typosquat = brand_lookalikes("microsft-login.com")
  assert any(h["brand"] == "microsoft" and h["kind"] == "typosquat" for h in typosquat)

  subdomain = brand_lookalikes("paypal.evil-host.com")
  assert any(h["brand"] == "paypal" for h in subdomain)


def test_url_red_flags():
  assert "raw IP address" in url_red_flags("http://192.168.1.10/login")
  assert "URL shortener" in url_red_flags("https://bit.ly/3xyz")
  assert "punycode domain" in url_red_flags("https://xn--pypal-4ve.com/login")
  assert "credentials trick (user@host)" in url_red_flags("https://paypal.com@evil.com/")


def test_parse_eml_extracts_signals_and_strips_zero_width(tmp_path: Path):
  eml = (
      "From: \"PayPal Security\" <alert@evil-sender.com>\r\n"
      "To: victim@example.com\r\n"
      "Reply-To: attacker@other-domain.net\r\n"
      "Subject: Urgent: Verify your account immediately\r\n"
      "Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\r\n"
      "MIME-Version: 1.0\r\n"
      "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n"
      "\r\n"
      "--BOUND\r\n"
      "Content-Type: text/html; charset=utf-8\r\n"
      "\r\n"
      "<html><body><p>Click\u200b here: "
      "<a href=\"http://192.0.2.5/steal\">https://paypal.com/verify</a></p></body></html>\r\n"
      "--BOUND\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n"
      "\r\n"
      "MZtest\r\n"
      "--BOUND--\r\n"
  )
  eml_path = tmp_path / "phish.eml"
  eml_path.write_bytes(eml.encode("utf-8"))

  parsed = parse_eml(eml_path)
  sig = parsed["signals"]
  assert sig["spf_fail"] is True
  assert sig["dkim_fail"] is True
  assert sig["dmarc_fail"] is True
  assert sig["cross_domain_reply_to"] is True
  assert sig["display_name_spoof"] is True
  assert sig["brand_link_mismatch_count"] == 1
  assert sig["risky_attachment_count"] == 1
  assert sig["suspicious_url_count"] == 1
  assert sig["urgency_term_count"] >= 2
  assert "\u200b" not in parsed["body_text"]
