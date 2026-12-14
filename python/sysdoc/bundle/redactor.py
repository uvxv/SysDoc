"""Deterministic Privacy-by-Default Redaction Engine (`sysdoc.bundle`).

Ordering invariant:
1. Secret tokens and secret-named key/value fields
2. Windows Security Identifiers (SIDs)
3. Hardware MAC addresses
4. Private, link-local, CGNAT, and ULA IPv4/IPv6 addresses (preserving loopback & wildcard)
5. Home directory path prefixes (sorted longest-first, strictly BEFORE username redaction)
6. Hostnames (sorted longest-first)
7. Usernames (sorted longest-first, boundary-safe for short 2-character usernames)
"""

from __future__ import annotations

import contextlib
import getpass
import ipaddress
import os
import platform
import re
import socket
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REDACTION_CATEGORIES = (
    "secrets",
    "windows_sids",
    "mac_addresses",
    "ip_addresses",
    "home_paths",
    "hostnames",
    "usernames",
)

SECRET_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "client_secret",
        "access_key",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "password",
        "passwd",
        "pwd",
        "bearer_token",
        "approval_token",
    }
)

NON_SECRET_SAFE_KEYS: frozenset[str] = frozenset(
    {
        "token_id",
        "manifest_sha256",
        "payload_sha256",
        "snapshot_hmac_sha256",
        "content_sha256",
        "entry_hash",
        "prev_hash",
        "audit_entry_hash",
        "sha256",
    }
)

USER_IDENTIFYING_KEYS: frozenset[str] = frozenset(
    {
        "user",
        "username",
        "user_name",
        "owner",
        "account",
    }
)

_RE_SD2_TOKEN = re.compile(r"\bsd2\.[0-9a-fA-F]+\.[0-9a-fA-F]+\b")
_RE_BEARER = re.compile(r"(?i)\b(Bearer)\s+([A-Za-z0-9._~+/=-]{12,})")
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_RE_KNOWN_SECRET_PREFIXES = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|sk-(?:live-|test-|proj-)?[A-Za-z0-9_-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r")\b"
)
_RE_INLINE_SECRET_KV = re.compile(
    r"(?i)\b(api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|"
    r"secret[_-]?key|private[_-]?key|password|passwd)\s*([=:])\s*([^\s\"',;}\]]+)"
)

_RE_WINDOWS_SID = re.compile(r"\bS-1-\d+(?:-\d+){2,}\b")
_RE_MAC_ADDR = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")

# Candidate IPv4 and IPv6 tokens (with optional `%zone` and `/prefix`), validated via `ipaddress`
_RE_IPV4_CANDIDATE = re.compile(
    r"(?<![0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![0-9A-Za-z.])"
)
_RE_IPV6_CANDIDATE = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:[0-9A-Fa-f]{1,4}:){1,7}:?[0-9A-Fa-f]{0,4}"
    r"(?:%[0-9A-Za-z_.-]+)?"
    r"(?:/\d{1,3})?"
    r"|::1(?:/128)?"
)

# Generic cross-OS user home path patterns
_RE_GENERIC_WIN_USERS = re.compile(r"(?i)[A-Za-z]:\\+Users\\+[^\\\s\"',;<>|?*]+")
_RE_GENERIC_WIN_FWD_USERS = re.compile(r"(?i)[A-Za-z]:/+Users/+[^/\s\"',;<>|?*]+")
_RE_GENERIC_MAC_USERS = re.compile(r"(?<![A-Za-z0-9_])/Users/(?!Shared\b)[^/\s\"',;:]+")
_RE_GENERIC_LINUX_HOME = re.compile(r"(?<![A-Za-z0-9_])/home/[^/\s\"',;:]+")


def _should_redact_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if addr.is_loopback or addr.is_unspecified:
        return False
    return bool(addr.is_private or addr.is_link_local)


class BundleRedactor:
    """Stateful redactor sanitizing structured JSON values and plain-text/Markdown strings."""

    def __init__(
        self,
        *,
        home_paths: Iterable[str] = (),
        hostnames: Iterable[str] = (),
        usernames: Iterable[str] = (),
    ) -> None:
        self.counts: dict[str, int] = {cat: 0 for cat in REDACTION_CATEGORIES}

        # Expand both slash orientations for every home path and sort LONGEST FIRST
        expanded_homes: set[str] = set()
        for hp in home_paths:
            cleaned = hp.strip().rstrip("\\/")
            if len(cleaned) >= 4:
                expanded_homes.add(cleaned)
                expanded_homes.add(cleaned.replace("\\", "/"))
                expanded_homes.add(cleaned.replace("/", "\\"))
        self._home_patterns: list[re.Pattern[str]] = [
            re.compile(re.escape(p), re.IGNORECASE if os.name == "nt" or ":" in p else 0)
            for p in sorted(expanded_homes, key=len, reverse=True)
        ]

        clean_hosts = {
            h.strip()
            for h in hostnames
            if h and h.strip() and len(h.strip()) >= 2 and h.strip().lower() != "localhost"
        }
        self._hostname_patterns: list[re.Pattern[str]] = [
            re.compile(rf"(?<![A-Za-z0-9_<]){re.escape(h)}(?![A-Za-z0-9_>])", re.IGNORECASE)
            for h in sorted(clean_hosts, key=len, reverse=True)
        ]

        clean_users = {u.strip() for u in usernames if u and u.strip() and len(u.strip()) >= 2}
        self._usernames_sorted = sorted(clean_users, key=len, reverse=True)
        self._username_regexes: list[tuple[str, list[re.Pattern[str]]]] = []
        for u in self._usernames_sorted:
            esc = re.escape(u)
            pats = [
                # DOMAIN\user or <REDACTED_HOSTNAME>\user
                re.compile(rf"(?i)(<REDACTED_HOSTNAME>|[A-Za-z0-9_.-]+)(\\+){esc}(?![A-Za-z0-9_])"),
                # user@host or user@<REDACTED_HOSTNAME>
                re.compile(
                    rf"(?i)(?<![A-Za-z0-9_]){esc}(@(?:\<REDACTED_HOSTNAME\>|[A-Za-z0-9.-]+))"
                ),
                # Standalone word-bounded username (never matches inside longer words like
                # 'high' or 'machine', and avoids matching `<REDACTED_...>` tags)
                re.compile(rf"(?<![A-Za-z0-9_</-])\b{esc}\b(?![A-Za-z0-9_>])", re.IGNORECASE),
            ]
            self._username_regexes.append((u, pats))

    @classmethod
    def from_environment(
        cls,
        *,
        extra_home_paths: Iterable[str] = (),
        extra_hostnames: Iterable[str] = (),
        extra_usernames: Iterable[str] = (),
    ) -> BundleRedactor:
        homes: list[str] = list(extra_home_paths)
        with contextlib.suppress(RuntimeError, OSError):
            homes.append(str(Path.home()))
        for env_k in ("USERPROFILE", "HOME"):
            val = os.environ.get(env_k)
            if val:
                homes.append(val)

        hosts: list[str] = list(extra_hostnames)
        for fn in (socket.gethostname, platform.node):
            with contextlib.suppress(OSError):
                h_val = fn()
                if h_val:
                    hosts.append(h_val)
                    if "." in h_val:
                        hosts.append(h_val.split(".", 1)[0])
        for env_k in ("COMPUTERNAME", "HOSTNAME"):
            val = os.environ.get(env_k)
            if val:
                hosts.append(val)

        users: list[str] = list(extra_usernames)
        with contextlib.suppress(Exception):
            u_val = getpass.getuser()
            if u_val:
                users.append(u_val)
        for env_k in ("USERNAME", "USER", "LOGNAME"):
            val = os.environ.get(env_k)
            if val:
                users.append(val)
        with contextlib.suppress(RuntimeError, OSError):
            home_leaf = Path.home().name
            if home_leaf:
                users.append(home_leaf)

        return cls(home_paths=homes, hostnames=hosts, usernames=users)

    def redact_value(self, value: Any, *, field_key: str | None = None) -> Any:
        """Recursively redact a JSON-compatible Python structure without altering dict keys."""
        key_lower = field_key.lower() if field_key else ""

        if isinstance(value, dict):
            return {k: self.redact_value(v, field_key=str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_value(item, field_key=field_key) for item in value]
        if not isinstance(value, str):
            return value

        if not value:
            return value

        if key_lower in SECRET_FIELD_NAMES and key_lower not in NON_SECRET_SAFE_KEYS:
            self.counts["secrets"] += 1
            return "<REDACTED_SECRET>"

        if key_lower == "hostname" and value != "<REDACTED_HOSTNAME>":
            self.counts["hostnames"] += 1
            return "<REDACTED_HOSTNAME>"

        if key_lower in USER_IDENTIFYING_KEYS and any(
            value.lower() == u.lower() for u in self._usernames_sorted
        ):
            self.counts["usernames"] += 1
            return "<REDACTED_USER>"

        return self.redact_text(value, field_key=key_lower)

    def redact_text(self, text: str, *, field_key: str = "") -> str:
        """Apply ordered multi-stage redaction to a string."""
        if not text:
            return text
        if field_key in NON_SECRET_SAFE_KEYS:
            return text

        out = text

        # 1. Secrets
        out, n = _RE_SD2_TOKEN.subn("<REDACTED_SECRET>", out)
        self.counts["secrets"] += n
        out, n = _RE_JWT.subn("<REDACTED_SECRET>", out)
        self.counts["secrets"] += n
        out, n = _RE_KNOWN_SECRET_PREFIXES.subn("<REDACTED_SECRET>", out)
        self.counts["secrets"] += n
        out, n = _RE_BEARER.subn(r"\1 <REDACTED_SECRET>", out)
        self.counts["secrets"] += n
        out, n = _RE_INLINE_SECRET_KV.subn(
            lambda m: (
                m.group(0)
                if m.group(3).startswith("<REDACTED_")
                else f"{m.group(1)}{m.group(2)}<REDACTED_SECRET>"
            ),
            out,
        )
        # Count only actual replacements not already redacted
        if n > 0 and "<REDACTED_SECRET>" in out:
            self.counts["secrets"] += n

        # 2. Windows SIDs
        out, n = _RE_WINDOWS_SID.subn("<REDACTED_SID>", out)
        self.counts["windows_sids"] += n

        # 3. MAC addresses
        out, n = _RE_MAC_ADDR.subn("<REDACTED_MAC>", out)
        self.counts["mac_addresses"] += n

        # 4. Private & link-local IPv4 / IPv6 addresses
        out = self._redact_ips_in_text(out)

        # 5. Home paths (longest first, strictly BEFORE usernames!)
        for hp_pat in self._home_patterns:
            out, n = hp_pat.subn("<REDACTED_HOME>", out)
            self.counts["home_paths"] += n

        for gen_pat in (
            _RE_GENERIC_WIN_USERS,
            _RE_GENERIC_WIN_FWD_USERS,
            _RE_GENERIC_MAC_USERS,
            _RE_GENERIC_LINUX_HOME,
        ):
            out, n = gen_pat.subn("<REDACTED_HOME>", out)
            self.counts["home_paths"] += n

        # 6. Hostnames
        for host_pat in self._hostname_patterns:
            out, n = host_pat.subn("<REDACTED_HOSTNAME>", out)
            self.counts["hostnames"] += n

        # 7. Usernames (after home_paths & hostnames)
        for _u, pats in self._username_regexes:
            out, n1 = pats[0].subn(r"\1\2<REDACTED_USER>", out)
            self.counts["usernames"] += n1
            out, n2 = pats[1].subn(r"<REDACTED_USER>\1", out)
            self.counts["usernames"] += n2
            out, n3 = pats[2].subn("<REDACTED_USER>", out)
            self.counts["usernames"] += n3

        return out

    def _redact_ips_in_text(self, text: str) -> str:
        def replace_v4(match: re.Match[str]) -> str:
            token = match.group(0)
            ip_part, sep, prefix = token.partition("/")
            try:
                ip_obj = ipaddress.IPv4Address(ip_part)
            except ipaddress.AddressValueError:
                return token
            if _should_redact_ip(ip_obj):
                self.counts["ip_addresses"] += 1
                return f"<REDACTED_IP>{sep}{prefix}" if sep else "<REDACTED_IP>"
            return token

        def replace_v6(match: re.Match[str]) -> str:
            token = match.group(0)
            if ":" not in token:
                return token
            without_prefix, slash, prefix = token.partition("/")
            ip_part, _pct, _zone = without_prefix.partition("%")
            try:
                ip_obj = ipaddress.IPv6Address(ip_part)
            except ipaddress.AddressValueError:
                return token
            if _should_redact_ip(ip_obj):
                self.counts["ip_addresses"] += 1
                return f"<REDACTED_IP>{slash}{prefix}" if slash else "<REDACTED_IP>"
            return token

        out = _RE_IPV4_CANDIDATE.sub(replace_v4, text)
        out = _RE_IPV6_CANDIDATE.sub(replace_v6, out)
        return out
