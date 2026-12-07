from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any


HIGH_CONFIDENCE_PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "bearer_token": re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    "url_secret": re.compile(r"(?i)[?&](?:token|access_token|api_key|apikey|key|secret|password)=[^&\s]{8,}"),
    "assigned_secret": re.compile(r"(?i)[\"']?(?:password|passwd|api_key|apikey|secret|token)[\"']?\s*[:=]\s*[\"'][^\"']{8,}[\"']"),
}

# Omit a credential-bearing value in full: YAML block/flow scalars and embedded
# JSON cannot safely be redacted one whitespace-delimited token at a time.
REDACTED = "<REDACTED>"
OMITTED = "OMITTED: credential-bearing content excluded.\n"
_SECRET_KEYS = (
    "password", "passwd", "api_key", "apikey", "secret", "token",
    "credentials", "credentials_file", "authorization", "proxy_authorization",
    "basic_auth", "oauth2", "http_headers", "cookie", "cookies",
    "client_secret", "access_token", "refresh_token", "bearer_token",
    "bearer_token_file", "password_file", "client_secret_file",
)
_KEY = "(?:" + "|".join(_SECRET_KEYS) + ")"
_ASSIGNMENT = re.compile(
    rf"(?i)(?<![a-z0-9_])(?:[a-z0-9]+[_-])*{_KEY}[\"']?\s*[:=]\s*(?=([^\n]*))"
)
_PLACEHOLDER = re.compile(
    r'''^(?:"<REDACTED>"|'<REDACTED>')(?=\s*$|\s*[,}\]])|^<REDACTED>\s*$'''
)


def credential_content(value: str) -> bool:
    # Inspect nested JSON/CSV quoting without decoding or retaining secret data.
    text = value
    for _ in range(4):
        text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)
        text = text.replace('\\"', '"').replace('""', '"')
    if any(pattern.search(text) for pattern in HIGH_CONFIDENCE_PATTERNS.values()):
        # Already redacted query parameters/assignments are harmless.
        without_markers = text.replace(REDACTED, "")
        if any(pattern.search(without_markers) for pattern in HIGH_CONFIDENCE_PATTERNS.values()):
            return True
    return any(not _PLACEHOLDER.match(match[1]) for match in _ASSIGNMENT.finditer(text))


def _secret_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(normalized == item or normalized.endswith("_" + item) for item in _SECRET_KEYS)


class Sanitizer:
    def __init__(self, username: str, hostname: str, home: str) -> None:
        self.username = username
        self.hostname = hostname
        self.home = home
        self.counts: dict[str, int] = {}

    def _sub(self, name: str, pattern: re.Pattern[str], replacement: str, text: str) -> str:
        text, count = pattern.subn(replacement, text)
        if count:
            self.counts[name] = self.counts.get(name, 0) + count
        return text

    def _redact_ip(self, match: re.Match[str]) -> str:
        value = match.group(0)
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return value
        if address.is_private or address.is_loopback or address.is_link_local:
            return value
        self.counts["public_ip"] = self.counts.get("public_ip", 0) + 1
        return "<PUBLIC_IP>"

    def text(self, value: str) -> str:
        if credential_content(value):
            self.counts["credential_content_omitted"] = self.counts.get("credential_content_omitted", 0) + 1
            return OMITTED
        text = value.replace("\x00", "")
        if self.home:
            text = self._sub("home_path", re.compile(re.escape(self.home)), "<HOME>", text)
        if self.username:
            text = self._sub("username", re.compile(rf"(?<![A-Za-z0-9]){re.escape(self.username)}(?![A-Za-z0-9])", re.I), "<USER>", text)
        if self.hostname:
            text = self._sub("hostname", re.compile(rf"(?<![A-Za-z0-9_.-]){re.escape(self.hostname)}(?![A-Za-z0-9_.-])", re.I), "<HOST>", text)
        text = self._sub("mac", re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b"), "<MAC>", text)
        text = self._sub("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<EMAIL>", text)
        text = self._sub("uuid", re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b"), "<UUID>", text)
        text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", self._redact_ip, text)
        text = self._sub(
            "url_secret",
            re.compile(r"(?i)([?&](?:token|access_token|api_key|apikey|key|secret|password)=)[^&\s]+"),
            r"\1<REDACTED>",
            text,
        )
        text = self._sub(
            "assigned_secret",
            re.compile(r"(?i)((?:password|passwd|api_key|apikey|secret|token)\s*[:=]\s*)[^\s,;]+"),
            r"\1<REDACTED>",
            text,
        )
        text = self._sub("ssid", re.compile(r"(?im)^([^\n]*(?:ssid|GENERAL\.CONNECTION)\s*[:=]\s*).+$"), r"\1<REDACTED>", text)
        return text

    def obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.obj(item) for item in value]
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                if _secret_key(str(key)):
                    result[self.text(str(key))] = REDACTED
                    self.counts["credential_fields"] = self.counts.get("credential_fields", 0) + 1
                else:
                    result[self.text(str(key))] = self.obj(item)
            return result
        return value


def scan_tree(root: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append({"file": str(path.relative_to(root)), "pattern": "read_error", "action": str(exc)})
            continue
        matches = ["credential_content"] if credential_content(text) else []
        if matches:
            path.write_text(
                "OMITTED: high-confidence secret pattern detected during privacy scan.\n",
                encoding="utf-8",
            )
            path.chmod(0o600)
            findings.append({"file": str(path.relative_to(root)), "pattern": ",".join(matches), "action": "file_omitted"})
    return findings
