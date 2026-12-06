"""Passive lexical URL triage. This module never resolves or visits a URL."""
from dataclasses import dataclass
import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048
LOW_THRESHOLD = 25
HIGH_THRESHOLD = 55
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0x[0-9a-f]+)\Z")


class InvalidURL(ValueError):
    """A URL outside the supported input grammar."""


@dataclass(frozen=True)
class Signal:
    code: str
    points: int
    explanation: str


@dataclass(frozen=True)
class URLAssessment:
    score: int
    risk: str
    signals: tuple[Signal, ...]
    method: str = "lexical-heuristic-v1"
    disclaimer: str = "Triage only; low risk does not establish safety."


def _parse(raw: str):
    # Reject ambiguous syntax before urlsplit can silently strip controls.
    if not raw or len(raw) > MAX_URL_LENGTH:
        raise InvalidURL("URL length must be between 1 and 2048 characters.")
    if any(c.isspace() or unicodedata.category(c).startswith("C") or c == "\\" for c in raw):
        raise InvalidURL("Whitespace, control characters and backslashes are unsupported.")
    try:
        url = urlsplit(raw)
        if url.scheme not in {"http", "https"} or not url.netloc or not url.hostname:
            raise ValueError
        authority = url.netloc.rsplit("@", 1)[-1]
        if authority.startswith("["):
            match = re.fullmatch(r"\[([^\]]+)\](?::([0-9]+))?", authority)
            if not match or "%" in match[1]:
                raise ValueError
            if ipaddress.ip_address(match[1]).version != 6:
                raise ValueError
        else:
            if not re.fullmatch(r"[^:\[\]%]+(?::[0-9]+)?", authority):
                raise ValueError
        port = url.port  # validates range and numeric syntax
        if port == 0 or "%" in url.hostname:
            raise ValueError
        host = url.hostname.rstrip(".")
        # Only one terminal DNS root label is allowed.
        if not host or url.hostname.endswith(".."):
            raise ValueError
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is None:
            ascii_host = host.encode("idna").decode("ascii").lower()
            labels = ascii_host.split(".")
            if len(ascii_host) > 253 or any(not _LABEL.fullmatch(label) for label in labels):
                raise ValueError
        else:
            ascii_host = host
            labels = []
        return url, port, address, labels, ascii_host
    except (ValueError, UnicodeError):
        raise InvalidURL("Expected an absolute HTTP(S) URL with a valid host and port.") from None


def assess_url(raw: str) -> URLAssessment:
    """Return explainable, deterministic indicators, not a probability or verdict."""
    url, port, address, labels, ascii_host = _parse(raw)
    signals: list[Signal] = []

    def add(code: str, points: int, explanation: str):
        signals.append(Signal(code, points, explanation))

    if url.scheme == "http":
        add("plain_http", 15, "The URL uses unencrypted HTTP.")
    if "@" in url.netloc:
        add("userinfo", 35, "The authority includes user information before the destination host.")
    if address is not None:
        add("ip_literal", 25, "The destination is an IP address rather than a DNS name.")
    elif labels and all(_NUMERIC_LABEL.fullmatch(label) for label in labels):
        add("numeric_host", 25, "The host uses an unusual all-numeric address-like spelling.")
    if any(label.startswith("xn--") for label in labels) or not url.hostname.isascii():
        add("internationalized_host", 15, "The host uses internationalized naming; inspect the spelling.")
    if len(labels) >= 5:
        add("many_host_labels", 10, "The host contains five or more DNS labels.")
    if len(ascii_host) >= 60:
        add("long_host", 10, "The host name contains at least 60 characters.")
    default_port = 443 if url.scheme == "https" else 80
    if port is not None and port != default_port:
        add("nondefault_port", 10, "The URL uses a non-default port for its scheme.")
    if len(raw) >= 150:
        add("long_url", 10, "The full URL contains at least 150 characters.")

    score = min(100, sum(signal.points for signal in signals))
    risk = "high" if score >= HIGH_THRESHOLD else "medium" if score >= LOW_THRESHOLD else "low"
    return URLAssessment(score, risk, tuple(signals))
