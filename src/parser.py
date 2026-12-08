"""Parse an .eml file into text, links, authentication results and phishing indicators."""
import email
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLES_DIR = BASE_DIR / "samples"

# Brands attackers often imitate, with the domains that legitimately belong to them.
BRANDS = {
    "microsoft": {"microsoft.com", "office.com", "office365.com", "live.com",
                  "outlook.com", "microsoftonline.com", "sharepoint.com",
                  "azure.com", "windows.com", "hotmail.com", "msn.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "gmail.com", "googlemail.com", "youtube.com",
               "googleusercontent.com", "googleapis.com", "gstatic.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amazon.co.uk", "amazon.de",
               "amazon.in", "amzn.com", "amzn.to", "amazonses.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "facebookmail.com", "fb.com", "meta.com",
                 "instagram.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com", "dropboxmail.com"},
    "linkedin": {"linkedin.com"},
    "adobe": {"adobe.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "chase": {"chase.com", "jpmorgan.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "whatsapp": {"whatsapp.com"},
    "yahoo": {"yahoo.com", "yahoo.co.uk", "yahoodns.net"},
}
ALL_BRAND_DOMAINS = {d for ds in BRANDS.values() for d in ds}

TWO_PART_TLDS = {"co.uk", "org.uk", "ac.uk", "com.au", "co.in", "com.pk",
                 "co.jp", "com.br", "co.za", "com.cn", "co.nz", "com.tr"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc"}
RISKY_EXTENSIONS = {"exe", "js", "vbs", "scr", "bat", "cmd", "lnk", "hta", "iso",
                    "img", "jar", "msi", "ps1", "html", "htm", "docm", "xlsm",
                    "pptm", "one", "svg"}
DOUBLE_EXTENSION = re.compile(
    r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(exe|js|vbs|scr|bat|cmd|lnk|html?)$", re.I)
URGENCY_PHRASES = [
    "verify your", "confirm your", "update your account", "password", "expire",
    "suspend", "locked", "unusual activity", "security alert", "sign in",
    "log in", "login", "immediately", "urgent", "within 24", "within 48",
    "act now", "gift card", "wire transfer", "overdue", "unauthorized",
]
ZERO_WIDTH = r"[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]"
HOMOGLYPHS = str.maketrans("013457", "oleast")


def extract_domain(addr_or_url: str) -> str:
  """Extract a lowercase domain/host from an email address or URL."""
  if not addr_or_url:
    return ""
  match = re.search(r"<([^>]+)>", addr_or_url)
  target = match.group(1).strip() if match else addr_or_url.strip()
  if "@" in target and "://" not in target:
    return target.split("@", 1)[1].lower().strip(">")
  if "://" not in target:
    target = "http://" + target
  try:
    return (urlparse(target).hostname or "").lower()
  except ValueError:
    return ""


def root_domain(domain: str) -> str:
  """Approximate registrable domain (sub.example.com -> example.com)."""
  parts = [p for p in domain.lower().split(".") if p]
  if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_TLDS:
    return ".".join(parts[-3:])
  if len(parts) >= 2:
    return ".".join(parts[-2:])
  return domain.lower()


def edit_distance(a: str, b: str) -> int:
  prev = list(range(len(b) + 1))
  for i, ca in enumerate(a, 1):
    cur = [i]
    for j, cb in enumerate(b, 1):
      cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
    prev = cur
  return prev[-1]


def brand_lookalikes(host: str) -> list[dict]:
  """Return brands that `host` imitates without belonging to them."""
  host = host.lower().strip(".")
  if not host or re.fullmatch(r"[\d.]+", host):
    return []
  root = root_domain(host)
  labels = host.split(".")
  tld_len = 2 if ".".join(labels[-2:]) in TWO_PART_TLDS else 1
  name_labels = labels[:-tld_len]
  tokens = [t for lab in name_labels for t in lab.split("-") if t]
  root_tokens = [t for t in root.split(".")[0].split("-") if t]
  hits = []
  for brand, real in BRANDS.items():
    if root in real:
      continue
    kind = None
    for tok in tokens:
      norm = tok.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
      if tok != brand and norm == brand:
        kind = "character substitution"
      elif tok != brand and len(tok) >= 6 and len(brand) >= 6 \
          and edit_distance(norm, brand) == 1:
        kind = "typosquat"
      elif tok == brand:
        kind = ("brand name inside another domain" if tok in root_tokens
                else "brand used as a subdomain of another site")
      if kind:
        break
    if kind:
      hits.append({"brand": brand, "domain": host, "kind": kind})
  return hits


class AnchorCollector(HTMLParser):
  """Collect (href, visible text) pairs from HTML, since stripping tags loses hrefs."""

  def __init__(self):
    super().__init__()
    self.anchors = []
    self._href = None
    self._text = []

  def handle_starttag(self, tag, attrs):
    attrs = dict(attrs)
    if tag == "a" and attrs.get("href"):
      self._flush()
      self._href, self._text = attrs["href"].strip(), []
    elif tag == "form" and attrs.get("action"):
      self.anchors.append((attrs["action"].strip(), ""))
    elif tag == "area" and attrs.get("href"):
      self.anchors.append((attrs["href"].strip(), ""))

  def handle_data(self, data):
    if self._href is not None:
      self._text.append(data)

  def handle_endtag(self, tag):
    if tag == "a":
      self._flush()

  def _flush(self):
    if self._href is not None:
      self.anchors.append((self._href, " ".join("".join(self._text).split())))
    self._href, self._text = None, []

  def close(self):
    self._flush()
    super().close()


def extract_html_anchors(raw_html: str) -> list[tuple[str, str]]:
  collector = AnchorCollector()
  try:
    collector.feed(raw_html)
    collector.close()
  except Exception:
    pass
  return [(h, t) for h, t in collector.anchors
          if h.lower().startswith(("http://", "https://"))]


def clean_html_to_text(raw_html: str) -> str:
  no_style = re.sub(r"<(style|script)[^>]*>.*?</\1>", " ", raw_html,
                    flags=re.S | re.I)
  no_tags = re.sub(r"<[^>]+>", " ", no_style)
  return " ".join(re.sub(ZERO_WIDTH, "", no_tags).split())


def extract_clean_urls(text: str) -> list[str]:
  cleaned = []
  for u in re.findall(r"https?://[^\s<>\"'\)\]]+", text):
    trimmed = u.rstrip(".,;:!?)]}>\"'")
    if trimmed and trimmed not in cleaned:
      cleaned.append(trimmed)
  return cleaned


def url_red_flags(url: str) -> list[str]:
  flags = []
  try:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    has_userinfo = "@" in parsed.netloc
  except ValueError:
    return ["malformed URL"]
  if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
    flags.append("raw IP address")
  if root_domain(host) in SHORTENERS:
    flags.append("URL shortener")
  if "xn--" in host:
    flags.append("punycode domain")
  if has_userinfo:
    flags.append("credentials trick (user@host)")
  return flags


def looks_like_domain_text(text: str) -> str:
  """If link text looks like a URL or domain, return its domain; else ''."""
  t = text.strip().lower()
  if not t or " " in t or len(t) > 100:
    return ""
  if re.fullmatch(r"(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/\S*)?", t):
    return extract_domain(t)
  return ""


def parse_eml(file_path: str | Path) -> dict:
  file_path = Path(file_path)
  with open(file_path, "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)

  plain_parts, html_parts, attachments = [], [], []
  for part in msg.walk():
    if part.is_multipart():
      continue
    content_type = part.get_content_type()
    filename = part.get_filename()
    is_body = content_type in ("text/plain", "text/html") \
        and part.get_content_disposition() != "attachment"
    if filename or part.get_content_disposition() == "attachment":
      payload = part.get_payload(decode=True) or b""
      name = filename or "unknown"
      ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
      attachments.append({
          "filename": name,
          "sha256": hashlib.sha256(payload).hexdigest(),
          "extension": ext,
          "risky": ext in RISKY_EXTENSIONS or bool(DOUBLE_EXTENSION.search(name)),
      })
    elif is_body:
      try:
        text = part.get_content()
      except Exception:
        continue
      (plain_parts if content_type == "text/plain" else html_parts).append(text)

  if plain_parts:
    body_text = " ".join(re.sub(ZERO_WIDTH, "", p) for p in plain_parts)
    body_text = " ".join(body_text.split())
  elif html_parts:
    body_text = clean_html_to_text(" ".join(html_parts))
  else:
    body_text = ""

  urls = extract_clean_urls(body_text)
  anchors = [a for h in html_parts for a in extract_html_anchors(h)]
  for href, _ in anchors:
    if href not in urls:
      urls.append(href)
  unique_domains = sorted({extract_domain(u) for u in urls if extract_domain(u)})
  unique_root_domains = sorted({root_domain(d) for d in unique_domains})

  # --- authentication ---
  auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", [])).lower()
  received_spf = str(msg.get("Received-SPF", "")).strip().lower()
  from_raw = str(msg.get("From", ""))
  reply_to = str(msg.get("Reply-To", ""))
  display_name, from_addr = parseaddr(from_raw)
  from_domain = extract_domain(from_addr or from_raw)
  from_root = root_domain(from_domain)
  reply_root = root_domain(extract_domain(reply_to))
  cross_domain_reply = bool(reply_root and from_root and reply_root != from_root)

  # --- phishing indicators ---
  lookalikes = []
  for host, where in [(from_domain, "sender"), (extract_domain(reply_to), "reply-to")] \
      + [(d, "link") for d in unique_domains]:
    for hit in brand_lookalikes(host):
      hit["where"] = where
      if hit not in lookalikes:
        lookalikes.append(hit)

  name_tokens = set(re.findall(r"[a-z0-9]+", display_name.lower()))
  spoofed_brand = next(
      (b for b, real in BRANDS.items()
       if b in name_tokens and from_root and from_root not in real), "")

  link_mismatches, brand_link_mismatches = [], []
  for href, text in anchors:
    shown = looks_like_domain_text(text)
    target = extract_domain(href)
    if shown and target and root_domain(shown) != root_domain(target):
      link_mismatches.append({"shown": root_domain(shown), "goes_to": root_domain(target)})
      if root_domain(shown) in ALL_BRAND_DOMAINS \
          and root_domain(target) not in ALL_BRAND_DOMAINS:
        brand_link_mismatches.append(link_mismatches[-1])

  red_flag_urls = {}
  for u in urls:
    for flag in url_red_flags(u):
      red_flag_urls.setdefault(flag, set()).add(extract_domain(u))
  url_flags = [{"flag": k, "domains": sorted(v)} for k, v in red_flag_urls.items()]

  haystack = f"{msg.get('Subject', '')} {body_text}".lower()
  urgency_terms = [p for p in URGENCY_PHRASES if p in haystack]
  risky_attachments = [a["filename"] for a in attachments if a["risky"]]

  return {
      "file": file_path.name,
      "from": from_raw,
      "to": str(msg.get("To", "")),
      "reply_to": reply_to,
      "subject": str(msg.get("Subject", "")),
      "signals": {
          "spf_fail": "spf=fail" in auth or "spf=softfail" in auth
                      or received_spf.startswith(("fail", "softfail")),
          "dkim_fail": "dkim=fail" in auth,
          "dmarc_fail": "dmarc=fail" in auth,
          "auth_header_present": bool(auth or received_spf),
          "reply_to_mismatch": bool(reply_to and reply_to != from_raw),
          "cross_domain_reply_to": cross_domain_reply,
          "lookalike_domain_count": len(lookalikes),
          "display_name_spoof": bool(spoofed_brand),
          "brand_link_mismatch_count": len(brand_link_mismatches),
          "link_text_mismatch_count": len(link_mismatches),
          "suspicious_url_count": len(url_flags),
          "risky_attachment_count": len(risky_attachments),
          "urgency_term_count": len(urgency_terms),
          "url_count": len(urls),
          "unique_domain_count": len(unique_domains),
          "attachment_count": len(attachments),
          "body_empty": not body_text,
      },
      "indicators": {
          "lookalike_domains": lookalikes,
          "display_name_spoof": spoofed_brand,
          "link_mismatches": link_mismatches[:5],
          "suspicious_urls": url_flags,
          "risky_attachments": risky_attachments,
          "urgency_terms": urgency_terms,
      },
      "domains": unique_domains,
      "root_domains": unique_root_domains,
      "urls": urls,
      "attachments": attachments,
      "body_preview": body_text[:300],
      "body_text": body_text,
  }


if __name__ == "__main__":
  eml_files = sorted(SAMPLES_DIR.rglob("*.eml")) if SAMPLES_DIR.exists() else []
  if not eml_files:
    print(f"No .eml files found in {SAMPLES_DIR}")
  for path in eml_files:
    parsed = parse_eml(path)
    preview = {k: v for k, v in parsed.items() if k != "body_text"}
    print(json.dumps(preview, indent=2))
    print("-" * 60)