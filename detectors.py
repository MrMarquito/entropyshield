import re
from dataclasses import dataclass, asdict
from entropy import shannon

@dataclass
class Finding:
    kind: str
    severity: str
    path: str
    score: float | None = None
    def to_dict(self): return asdict(self)

SECRETS = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "stripe_key": re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
}
PII = {
    "jwt": re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
}
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
HEX = re.compile(r"^[0-9a-fA-F]+$")

def luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(x * 2, 10)) for x in d[1::2])) % 10 == 0

def _is_secret(tok: str) -> tuple[bool, float]:
    h = shannon(tok)
    if HEX.match(tok):
        return (len(tok) >= 32 and h >= 3.0), h
    mixed = any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)
    return (h >= 4.0 and mixed), h

def scan_string(s: str, path: str):
    found: list[Finding] = []

    def sub(kind, severity, label, score=None):
        def _r(m):
            found.append(Finding(kind, severity, path, score))
            return label
        return _r

    for kind, rx in SECRETS.items():
        s = rx.sub(sub(kind, "block", "[REDACTED_SECRET]"), s)
    for kind, rx in PII.items():
        s = rx.sub(sub(kind, "mask", f"[{kind.upper()}]"), s)

    def card(m):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn(digits):
            found.append(Finding("credit_card", "mask", path))
            return "[CARD]"
        return m.group()
    s = CARD.sub(card, s)

    def token(m):
        ok, h = _is_secret(m.group())
        if ok:
            found.append(Finding("high_entropy", "block", path, round(h, 2)))
            return "[REDACTED_SECRET]"
        return m.group()
    s = TOKEN.sub(token, s)
    return s, found

def inspect(obj, path="$"):
    if isinstance(obj, str):
        return scan_string(obj, path)
    if isinstance(obj, dict):
        out, allf = {}, []
        for k, v in obj.items():
            out[k], f = inspect(v, f"{path}.{k}")
            allf += f
        return out, allf
    if isinstance(obj, list):
        out, allf = [], []
        for i, v in enumerate(obj):
            c, f = inspect(v, f"{path}[{i}]")
            out.append(c); allf += f
        return out, allf
    return obj, []

def decide(findings: list[Finding]) -> str:
    if any(f.severity == "block" for f in findings): return "BLOCK"
    if findings: return "MASK"
    return "ALLOW"
