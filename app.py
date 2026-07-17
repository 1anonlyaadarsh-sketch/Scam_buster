"""
Scam Buster — Flask Backend
============================
Hybrid threat-analysis API for school exhibition demos.
Uses a local rule-based regex engine by default, with optional
LLM deep-analysis when an API key is configured.
"""

import os
import re
import json
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.parse import urlparse

from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# ---------------------------------------------------------------------------
# CONFIGURATION — plug in your LLM API key here (or via environment variable)
# ---------------------------------------------------------------------------
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")

# Which LLM provider to use when a key is present: "openai" | "gemini" | ""
LLM_PROVIDER = os.environ.get("LLM_PROVIDER", "gemini" if GEMINI_API_KEY else "openai")


# ---------------------------------------------------------------------------
# DATA MODELS
# ---------------------------------------------------------------------------
@dataclass
class ThreatFinding:
    """A single detected red flag."""
    category: str          # e.g. "Urgent Language", "Suspicious URL"
    description: str       # Human-readable explanation
    severity: int          # 1 (low) – 5 (critical)
    matched_text: str = "" # The exact substring that triggered this rule


@dataclass
class AnalysisResult:
    """Complete analysis payload returned to the frontend."""
    threat_level: int                          # 0–100
    risk_label: str                            # "Safe" | "Low" | "Medium" | "High" | "Extreme"
    highlighted_html: str                      # Input with <mark> tags around red flags
    findings: list = field(default_factory=list)
    action_plan: str = ""
    analysis_source: str = "rule_engine"       # "rule_engine" | "llm" | "hybrid"


# ---------------------------------------------------------------------------
# RULE-BASED REGEX ENGINE
# ---------------------------------------------------------------------------

# --- Suspicious TLDs commonly abused in phishing ---
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".buzz", ".icu", ".cam", ".rest",
    ".work", ".live", ".monster", ".sbs", ".cfd", ".shop", ".bond",
}

# --- Known brand impersonation patterns (misspellings / homoglyphs) ---
FAKE_BRAND_PATTERNS = [
    (r"netf[il1][xks]", "Misspelled 'Netflix' domain — classic brand impersonation"),
    (r"us-?ps\b", "Fake USPS branding detected"),
    (r"paypa[il1]", "Misspelled 'PayPal' domain"),
    (r"amaz[o0]n[-.]?security", "Fake Amazon security page"),
    (r"app[il1]e[-.]?id", "Fake Apple ID portal"),
    (r"micros[o0]ft[-.]?365", "Fake Microsoft 365 login"),
    (r"chase[-.]?bank", "Possible fake Chase bank portal"),
    (r"wellsfarg[o0]", "Possible fake Wells Fargo portal"),
    (r"irs[-.]?gov[-.]?(?!\.gov\b)", "Fake IRS domain (real IRS uses .gov only)"),
    (r"fedex[-.]?track", "Fake FedEx tracking page"),
    (r"whatsapp[-.]?verify", "Fake WhatsApp verification page"),
]

# --- High-trigger scam keyword groups ---
SCAM_KEYWORD_GROUPS = [
    {
        "category": "Urgent Language",
        "severity": 4,
        "patterns": [
            r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"\bact now\b",
            r"\blimited time\b", r"\bexpires?\b", r"\bwithin 24 hours\b",
            r"\blast chance\b", r"\bfinal notice\b", r"\btime[- ]sensitive\b",
        ],
        "description": "Urgent language detected — scammers create false time pressure",
    },
    {
        "category": "Account Suspension",
        "severity": 5,
        "patterns": [
            r"\bsuspended\b", r"\blocked\b", r"\blocked\b", r"\bdeactivated\b",
            r"\baccount (will be )?closed\b", r"\bpermanently disabled\b",
            r"\bverify (your )?account\b", r"\bconfirm (your )?identity\b",
        ],
        "description": "Account suspension / verification threat — common phishing tactic",
    },
    {
        "category": "Payment / Financial Pressure",
        "severity": 5,
        "patterns": [
            r"\bpayment failed\b", r"\boverdue\b", r"\boutstanding (balance|payment)\b",
            r"\brefund (pending|available)\b", r"\bwire transfer\b",
            r"\bgift card\b", r"\bbitcoin\b", r"\bcrypto\b", r"\busdt\b",
            r"\bvenmo\b", r"\bcash ?app\b", r"\bzelle\b",
        ],
        "description": "Financial pressure or unusual payment method requested",
    },
    {
        "category": "Package / Delivery Scam",
        "severity": 4,
        "patterns": [
            r"\bpackage (undelivered|not delivered|held|delayed)\b",
            r"\bdelivery (failed|attempt)\b", r"\bcustoms (fee|hold)\b",
            r"\bshipping (fee|charge)\b", r"\btracking (number|update)\b",
        ],
        "description": "Fake delivery notification — often leads to credential theft",
    },
    {
        "category": "Credential Harvesting",
        "severity": 5,
        "patterns": [
            r"\bpassword\b", r"\bsocial security\b", r"\bssn\b",
            r"\bbank (account|details)\b", r"\bcredit card\b",
            r"\bpin code\b", r"\botp\b", r"\bverification code\b",
            r"\blogin credentials\b", r"\b2fa\b",
        ],
        "description": "Requests for sensitive credentials — NEVER share via SMS/email links",
    },
    {
        "category": "Family Emergency Scam",
        "severity": 5,
        "patterns": [
            r"\b(mom|mother|dad|father|parent).{0,30}(lost|broke|new) (my )?phone\b",
            r"\bthis is (your )?(son|daughter|kid|child)\b",
            r"\bin (an )?accident\b", r"\barrested\b", r"\bin jail\b",
            r"\bneed money (urgently|now|asap)\b",
        ],
        "description": "Family emergency impersonation — verify by calling the person directly",
    },
    {
        "category": "Prize / Lottery Scam",
        "severity": 4,
        "patterns": [
            r"\bcongratulations\b", r"\byou('ve| have) won\b",
            r"\blottery\b", r"\bfree (iphone|ipad|gift)\b",
            r"\bclaim (your )?prize\b", r"\bwinner\b",
        ],
        "description": "Too-good-to-be-true prize notification",
    },
    {
        "category": "Authority Impersonation",
        "severity": 5,
        "patterns": [
            r"\birs\b", r"\bfbi\b", r"\bpolice department\b",
            r"\bcourt order\b", r"\bwarrant\b", r"\blegal action\b",
            r"\btax (refund|owed|evasion)\b",
        ],
        "description": "Government/law enforcement impersonation — real agencies don't contact via SMS",
    },
    {
        "category": "Action Required",
        "severity": 3,
        "patterns": [
            r"\baction required\b", r"\bimmediate action\b",
            r"\bclick (here|below|link)\b", r"\btap (here|link)\b",
            r"\bupdate (your )?(info|information|details)\b",
        ],
        "description": "Generic 'action required' phrasing — hallmark of phishing",
    },
]

# Regex to extract URLs from free text
URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|"
    r"www\.[^\s<>\"']+|"
    r"[a-zA-Z0-9][-a-zA-Z0-9]{0,62}\.(?:com|net|org|io|co|xyz|top|click|icu|cam|rest|work|live|shop|bond|sbs|cfd|monster|buzz)/[^\s<>\"']*",
    re.IGNORECASE,
)


def _analyze_urls(text: str) -> list[ThreatFinding]:
    """Detect suspicious URL structures in the input."""
    findings: list[ThreatFinding] = []
    urls = URL_PATTERN.findall(text)

    for url in urls:
        # Normalise for parsing
        parse_target = url if url.startswith("http") else f"http://{url}"
        try:
            parsed = urlparse(parse_target)
        except Exception:
            continue

        hostname = (parsed.hostname or "").lower()
        full_url_lower = url.lower()

        # --- Suspicious TLD ---
        for tld in SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                findings.append(ThreatFinding(
                    category="Suspicious URL",
                    description=f"URL uses high-risk TLD '{tld}' commonly seen in phishing",
                    severity=4,
                    matched_text=url,
                ))
                break

        # --- IP address instead of domain ---
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
            findings.append(ThreatFinding(
                category="Suspicious URL",
                description="URL uses a raw IP address instead of a legitimate domain",
                severity=5,
                matched_text=url,
            ))

        # --- Excessive subdomains (e.g. login.secure.bank-verify.com.evil.xyz) ---
        if hostname.count(".") >= 4:
            findings.append(ThreatFinding(
                category="Suspicious URL",
                description="URL has excessive subdomains — a common obfuscation technique",
                severity=3,
                matched_text=url,
            ))

        # --- @ symbol in URL (credential injection trick) ---
        if "@" in url:
            findings.append(ThreatFinding(
                category="Suspicious URL",
                description="URL contains '@' — may hide the real destination domain",
                severity=5,
                matched_text=url,
            ))

        # --- Fake brand patterns ---
        for pattern, desc in FAKE_BRAND_PATTERNS:
            if re.search(pattern, full_url_lower):
                findings.append(ThreatFinding(
                    category="Brand Impersonation",
                    description=desc,
                    severity=5,
                    matched_text=url,
                ))

        # --- URL shorteners ---
        shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}
        if any(hostname == s or hostname.endswith(f".{s}") for s in shorteners):
            findings.append(ThreatFinding(
                category="Suspicious URL",
                description="Shortened URL detected — hides the real destination",
                severity=3,
                matched_text=url,
            ))

        # --- HTTP (not HTTPS) ---
        if url.lower().startswith("http://"):
            findings.append(ThreatFinding(
                category="Suspicious URL",
                description="Unencrypted HTTP link — legitimate services use HTTPS",
                severity=2,
                matched_text=url,
            ))

    return findings


def _analyze_keywords(text: str) -> list[ThreatFinding]:
    """Match input against known scam keyword groups."""
    findings: list[ThreatFinding] = []
    text_lower = text.lower()

    for group in SCAM_KEYWORD_GROUPS:
        for pattern in group["patterns"]:
            match = re.search(pattern, text_lower, re.IGNORECASE)
            if match:
                # Recover original-case substring from source text
                start, end = match.span()
                original = text[start:end]
                findings.append(ThreatFinding(
                    category=group["category"],
                    description=group["description"],
                    severity=group["severity"],
                    matched_text=original,
                ))
                break  # One hit per group is enough

    return findings


def _calculate_threat_level(findings: list[ThreatFinding]) -> int:
    """Convert list of findings into a 0–100 threat score."""
    if not findings:
        return 0

    # Weighted sum capped at 100
    score = sum(f.severity * 8 for f in findings)
    return min(score, 100)


def _risk_label(level: int) -> str:
    if level == 0:
        return "Safe"
    if level <= 25:
        return "Low"
    if level <= 50:
        return "Medium"
    if level <= 75:
        return "High"
    return "Extreme"


def _build_action_plan(level: int, findings: list[ThreatFinding]) -> str:
    """Generate a clear, bold action recommendation."""
    if level == 0:
        return "✅ No major red flags detected. Still exercise caution — when in doubt, verify through official channels."

    categories = {f.category for f in findings}

    if level >= 75:
        base = "🚨 DO NOT CLICK any links. DO NOT reply. DO NOT share personal information."
        if "Family Emergency Scam" in categories:
            base += " Call your family member directly on their known number to verify."
        elif "Credential Harvesting" in categories or "Brand Impersonation" in categories:
            base += " Go directly to the official website (type the URL yourself) — never use links from messages."
        elif "Suspicious URL" in categories or "Brand Impersonation" in categories:
            base += " Block the sender immediately and report as spam/phishing."
        else:
            base += " Block this sender and report the message to your carrier or email provider."
        return base

    if level >= 50:
        return "⚠️ HIGH RISK — Do not click links or respond. Verify independently through official customer service channels before taking any action."

    if level >= 25:
        return "⚡ CAUTION ADVISED — This message shows some warning signs. Do not share personal info or click links until you verify the sender through a trusted channel."

    return "ℹ️ Minor concerns detected. Stay vigilant and avoid clicking unfamiliar links."


def _build_highlighted_html(text: str, findings: list[ThreatFinding]) -> str:
    """Wrap matched substrings in <mark> tags for frontend display."""
    import html as html_module

    if not findings:
        return html_module.escape(text)

    # Collect unique match spans (start, end) — prefer longer matches
    spans: list[tuple[int, int, str]] = []
    for f in findings:
        if not f.matched_text:
            continue
        # Find all occurrences case-insensitively
        for m in re.finditer(re.escape(f.matched_text), text, re.IGNORECASE):
            spans.append((m.start(), m.end(), f.category))

    if not spans:
        return html_module.escape(text)

    # Merge overlapping spans
    spans.sort(key=lambda s: s[0])
    merged: list[tuple[int, int, str]] = []
    for start, end, cat in spans:
        if merged and start <= merged[-1][1]:
            prev_start, prev_end, prev_cat = merged[-1]
            merged[-1] = (prev_start, max(prev_end, end), prev_cat)
        else:
            merged.append((start, end, cat))

    # Build HTML
    parts: list[str] = []
    cursor = 0
    for start, end, cat in merged:
        parts.append(html_module.escape(text[cursor:start]))
        parts.append(
            f'<mark class="flag-highlight" data-category="{html_module.escape(cat)}">'
            f"{html_module.escape(text[start:end])}</mark>"
        )
        cursor = end
    parts.append(html_module.escape(text[cursor:]))
    return "".join(parts)


def analyze_with_rules(text: str) -> AnalysisResult:
    """Run the full local rule-based analysis pipeline."""
    text = text.strip()
    if not text:
        return AnalysisResult(
            threat_level=0,
            risk_label="Safe",
            highlighted_html="",
            findings=[],
            action_plan="Please paste a message, email snippet, or URL to analyze.",
            analysis_source="rule_engine",
        )

    url_findings = _analyze_urls(text)
    keyword_findings = _analyze_keywords(text)

    # Deduplicate by (category, matched_text)
    seen = set()
    all_findings: list[ThreatFinding] = []
    for f in url_findings + keyword_findings:
        key = (f.category, f.matched_text.lower())
        if key not in seen:
            seen.add(key)
            all_findings.append(f)

    # Sort by severity descending
    all_findings.sort(key=lambda f: f.severity, reverse=True)

    level = _calculate_threat_level(all_findings)

    return AnalysisResult(
        threat_level=level,
        risk_label=_risk_label(level),
        highlighted_html=_build_highlighted_html(text, all_findings),
        findings=all_findings,
        action_plan=_build_action_plan(level, all_findings),
        analysis_source="rule_engine",
    )


# ---------------------------------------------------------------------------
# OPTIONAL LLM DEEP-ANALYSIS (Gemini / OpenAI)
# ---------------------------------------------------------------------------

def analyze_with_llm(text: str) -> Optional[AnalysisResult]:
    """
    Send text to an LLM for semantic threat analysis.
    Returns None if no API key is configured or the call fails,
    allowing graceful fallback to the rule engine.
    """
    if LLM_PROVIDER == "openai" and OPENAI_API_KEY:
        return _call_openai(text)
    if LLM_PROVIDER == "gemini" and GEMINI_API_KEY:
        return _call_gemini(text)
    return None


def _call_openai(text: str) -> Optional[AnalysisResult]:
    """OpenAI GPT analysis — requires OPENAI_API_KEY."""
    try:
        import urllib.request

        payload = json.dumps({
            "model": "gpt-4o-mini",
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a cybersecurity expert analyzing potential phishing/scam messages. "
                        "Respond ONLY with valid JSON matching this schema:\n"
                        '{"threat_level": 0-100, "risk_label": "Safe|Low|Medium|High|Extreme", '
                        '"findings": [{"category": str, "description": str, "severity": 1-5, "matched_text": str}], '
                        '"action_plan": str}'
                    ),
                },
                {"role": "user", "content": f"Analyze this for scam/phishing indicators:\n\n{text}"},
            ],
            "temperature": 0.2,
        }).encode()

        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {OPENAI_API_KEY}",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())

        content = data["choices"][0]["message"]["content"]
        # Strip markdown code fences if present
        content = re.sub(r"^```(?:json)?\n?", "", content.strip())
        content = re.sub(r"\n?```$", "", content)
        parsed = json.loads(content)

        findings = [
            ThreatFinding(**f) for f in parsed.get("findings", [])
        ]
        return AnalysisResult(
            threat_level=parsed.get("threat_level", 0),
            risk_label=parsed.get("risk_label", "Safe"),
            highlighted_html=_build_highlighted_html(text, findings),
            findings=findings,
            action_plan=parsed.get("action_plan", ""),
            analysis_source="llm",
        )
    except Exception as exc:
        app.logger.warning("OpenAI analysis failed, falling back to rules: %s", exc)
        return None


def _call_gemini(text: str) -> Optional[AnalysisResult]:
    """Google Gemini analysis — requires GEMINI_API_KEY."""
    try:
        import urllib.request

        payload = json.dumps({
            "contents": [{
                "parts": [{
                    "text": (
                        "You are a cybersecurity expert. Analyze this message for scam/phishing indicators. "
                        "Respond ONLY with valid JSON (no markdown):\n"
                        '{"threat_level": 0-100, "risk_label": "Safe|Low|Medium|High|Extreme", '
                        '"findings": [{"category": str, "description": str, "severity": 1-5, "matched_text": str}], '
                        '"action_plan": str}\n\n'
                        f"Message to analyze:\n{text}"
                    ),
                }],
            }],
            "generationConfig": {"temperature": 0.2},
        }).encode()

        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"gemini-2.0-flash:generateContent?key={GEMINI_API_KEY}"
        )
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())

        content = data["candidates"][0]["content"]["parts"][0]["text"]
        content = re.sub(r"^```(?:json)?\n?", "", content.strip())
        content = re.sub(r"\n?```$", "", content)
        parsed = json.loads(content)

        findings = [ThreatFinding(**f) for f in parsed.get("findings", [])]
        return AnalysisResult(
            threat_level=parsed.get("threat_level", 0),
            risk_label=parsed.get("risk_label", "Safe"),
            highlighted_html=_build_highlighted_html(text, findings),
            findings=findings,
            action_plan=parsed.get("action_plan", ""),
            analysis_source="llm",
        )
    except Exception as exc:
        app.logger.warning("Gemini analysis failed, falling back to rules: %s", exc)
        return None


def _merge_results(text: str, rule_result: AnalysisResult, llm_result: AnalysisResult) -> AnalysisResult:
    """Combine rule-based and LLM findings for hybrid analysis."""
    seen = set()
    merged_findings: list[ThreatFinding] = []

    for f in llm_result.findings + rule_result.findings:
        key = (f.category, f.matched_text.lower())
        if key not in seen:
            seen.add(key)
            merged_findings.append(f)

    merged_findings.sort(key=lambda f: f.severity, reverse=True)
    level = max(rule_result.threat_level, llm_result.threat_level)
    level = max(level, _calculate_threat_level(merged_findings))

    return AnalysisResult(
        threat_level=level,
        risk_label=_risk_label(level),
        highlighted_html=_build_highlighted_html(text, merged_findings),
        findings=merged_findings,
        action_plan=llm_result.action_plan or rule_result.action_plan,
        analysis_source="hybrid",
    )


# ---------------------------------------------------------------------------
# ROUTES
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Serve the main Scam Buster UI."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    POST /analyze
    Body JSON: { "text": "<suspicious message or URL>" }
    Returns: threat_level, risk_label, highlighted_html, findings[], action_plan
    """
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()

    if not text:
        return jsonify({"error": "No text provided."}), 400

    # 1. Always run local rule engine (fast, offline-capable)
    rule_result = analyze_with_rules(text)

    # 2. Attempt LLM deep analysis if API key is configured
    llm_result = analyze_with_llm(text)

    if llm_result:
        final = _merge_results(text, rule_result, llm_result)
    else:
        final = rule_result

    # Serialise dataclass → JSON-friendly dict
    response = {
        "threat_level": final.threat_level,
        "risk_label": final.risk_label,
        "highlighted_html": final.highlighted_html,
        "findings": [asdict(f) for f in final.findings],
        "action_plan": final.action_plan,
        "analysis_source": final.analysis_source,
    }
    return jsonify(response)


# ---------------------------------------------------------------------------
# PRESET EXAMPLES (also exposed via API for the frontend)
# ---------------------------------------------------------------------------
EXAMPLE_SCAMS = {
    "usps_delivery": {
        "label": "📦 Fake USPS Delivery",
        "text": (
            "USPS Alert: Your package could not be delivered due to an incorrect address. "
            "A $2.99 re-delivery fee is required. Pay now to avoid return: "
            "http://us-ps-delivery.xyz/track?id=8847291"
        ),
    },
    "netflix_suspended": {
        "label": "🎬 Netflix Account Suspended",
        "text": (
            "URGENT: Your Netflix account has been suspended due to a failed payment. "
            "Update your billing info within 24 hours or lose access permanently. "
            "Verify now: https://netf1ix-billing.top/update"
        ),
    },
    "family_emergency": {
        "label": "👨‍👩‍👧 Family Emergency",
        "text": (
            "Mom its me i lost my phone and this is my new number. "
            "I was in an accident and need money urgently please send $500 via Zelle "
            "to this account ASAP dont tell dad"
        ),
    },
    "irs_tax": {
        "label": "🏛️ Fake IRS Notice",
        "text": (
            "FINAL NOTICE from IRS: You have unpaid taxes of $4,872. "
            "Immediate action required to avoid legal action and arrest warrant. "
            "Pay via Bitcoin to avoid prosecution: https://irs-tax-refund.click/pay"
        ),
    },
    "amazon_prize": {
        "label": "🎁 Amazon Prize Scam",
        "text": (
            "Congratulations! You've won a FREE iPhone 16 Pro in the Amazon Customer "
            "Appreciation Draw! Claim your prize before it expires: "
            "https://amaz0n-prize-winner.rest/claim?id=AMZ99281"
        ),
    },
}


@app.route("/examples")
def examples():
    """Return preset scam examples for the demo buttons."""
    return jsonify(EXAMPLE_SCAMS)


# ---------------------------------------------------------------------------
# ENTRY POINT
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
