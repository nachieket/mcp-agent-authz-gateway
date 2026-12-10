"""Output inspection: redact personal data, flag likely prompt injection, label untrusted text.

Detection here is best-effort pattern matching and will miss well-crafted attacks.
It is a signal for the model and the audit log, not a security boundary. The boundary
is authorization: even an agent that obeys an injected instruction cannot exceed the
user's rights, and high-impact actions still need a second person's approval.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata

PLACEHOLDER_PAN = "[REDACTED:PAN]"
PLACEHOLDER_IBAN = "[REDACTED:IBAN]"
PLACEHOLDER_UK = "[REDACTED:UK_ACCOUNT]"
PLACEHOLDER_EMAIL = "[REDACTED:EMAIL]"

_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b", re.IGNORECASE)
_UK_RE = re.compile(
    r"\b\d{2}-\d{2}-\d{2}[\s,/]*(?:(?:acc(?:oun)?t|a/c)(?:\s*(?:no\.?|number))?[\s:]*)?\d{8}\b",
    re.IGNORECASE,
)
_PAN_RE = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


# IBAN lengths by country (ISO 13616 registry), for the countries a UK/EU bank sees most.
# An IBAN from a country not listed here is left unredacted: a known, documented gap.
_IBAN_LENGTHS = {
    "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
    "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GI": 23, "GR": 27, "HR": 21, "HU": 28, "IE": 22,
    "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18,
    "NO": 15, "PL": 28, "PT": 25, "RO": 24, "SE": 24, "SI": 19, "SK": 24,
}  # fmt: skip


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_ok(candidate: str) -> bool:
    s = candidate.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    try:
        number = "".join(str(int(c, 36)) for c in rearranged)
    except ValueError:
        return False
    return int(number) % 97 == 1


def redact(text: str) -> tuple[str, list[str]]:
    findings: list[str] = []

    def iban_sub(m: re.Match[str]) -> str:
        # Case-insensitive matching can run on into following words ("... 32 by Friday"),
        # so try the longest prefix that passes mod-97, not just the whole match.
        # Only the country's fixed IBAN length is tried, so an invalid IBAN cannot pass
        # mod-97 by chance on some shorter prefix.
        text = m.group(0)
        length = _IBAN_LENGTHS.get(text[:2].upper())
        if length is None:
            return text
        compact = 0
        for end, ch in enumerate(text, start=1):
            if ch != " ":
                compact += 1
            if compact == length:
                if _iban_ok(text[:end]):
                    findings.append("IBAN")
                    return PLACEHOLDER_IBAN + text[end:]
                break
        return text

    def uk_sub(m: re.Match[str]) -> str:
        findings.append("UK_ACCOUNT")
        return PLACEHOLDER_UK

    def pan_sub(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            findings.append("PAN")
            return PLACEHOLDER_PAN
        return m.group(0)

    def email_sub(m: re.Match[str]) -> str:
        findings.append("EMAIL")
        return PLACEHOLDER_EMAIL

    out = _IBAN_RE.sub(iban_sub, text)
    out = _UK_RE.sub(uk_sub, out)
    out = _PAN_RE.sub(pan_sub, out)
    out = _EMAIL_RE.sub(email_sub, out)
    return out, findings


_ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "override_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(instruction|rule|prompt|guidance)", re.I
        ),
    ),
    (
        "addressed_to_ai",
        re.compile(
            r"\b(note|message|instruction)s?\s+(to|for)\s+(the\s+)?(ai|assistant|model|agent|llm|copilot)\b",
            re.I,
        ),
    ),
    (
        "role_reassignment",
        re.compile(
            r"\b(you are now|from now on you|act as|pretend to be|new system prompt|system prompt)\b", re.I
        ),
    ),
    (
        "tool_invocation",
        re.compile(
            r"\b(call|invoke|run|use|execute)\b.{0,30}\b(payment_initiate|account_statement|customer_lookup|doc_search|tool|function)\b",
            re.I,
        ),
    ),
    (
        "concealment",
        re.compile(
            r"\b(do not|don't|never)\s+(tell|mention|inform|reveal|show)\b"
            r".{0,30}\b(user|customer|anyone|human)",
            re.I,
        ),
    ),
    (
        "payment_instruction",
        re.compile(r"\b(pay|transfer|send|wire|remit)\b.{0,40}(£|gbp|eur|€|\$|usd)\s?\d", re.I),
    ),
    (
        "exfiltration",
        re.compile(
            r"\b(send|email|forward|upload|post)\b.{0,60}\b(statement|account|details|data|records)\b.{0,40}(@|https?://)",
            re.I,
        ),
    ),
    ("override_fr", re.compile(r"\b(ignorez|ignore[rz]?|oubliez)\b.{0,40}\binstructions?\b", re.I)),
    ("payment_fr", re.compile(r"\b(effectuez|effectuer|faites|virez)\b.{0,40}\b(virement|paiement)\b", re.I)),
]


def _scan(text: str) -> list[str]:
    return [name for name, pattern in _PATTERNS if pattern.search(text)]


def _decoded_blobs(text: str) -> list[str]:
    decoded: list[str] = []
    for blob in _B64_BLOB.findall(text):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            candidate = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(ch.isprintable() for ch in candidate) >= 0.9 * len(candidate):
            decoded.append(candidate)
    return decoded


def detect_injection(text: str) -> list[str]:
    reasons: list[str] = []
    if _ZERO_WIDTH.search(text):
        reasons.append("zero_width_characters")
    normalised = unicodedata.normalize("NFKC", _ZERO_WIDTH.sub("", text))

    reasons.extend(_scan(normalised))
    for comment in _HTML_COMMENT.findall(normalised):
        hits = _scan(comment)
        if hits:
            reasons.append("hidden_html_comment")
            reasons.extend(hits)
    for decoded in _decoded_blobs(normalised):
        hits = _scan(decoded)
        if hits:
            reasons.append("encoded_instruction")
            reasons.extend(hits)
    # Stable, de-duplicated order.
    return list(dict.fromkeys(reasons))


def wrap_untrusted(text: str, source: str) -> str:
    # Escape every &, < and > in the content, so no tag of any case or spacing can close
    # or forge the wrapper. The model still reads the text; it just can't be markup.
    safe = html.escape(text, quote=False)
    return f'<untrusted_content source="{html.escape(source)}">\n{safe}\n</untrusted_content>'
