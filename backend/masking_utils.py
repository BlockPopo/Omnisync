"""Pseudonymization of internal identifiers before text leaves the network (data-loss prevention).

Private IPs, e-mail addresses and internal domain names are swapped for stable placeholders such as
[INTERNAL_IP_1] / [USER_EMAIL_1] / [INTERNAL_DOMAIN_1]. One masker instance is one analysis session: the same
value always gets the same placeholder, the mapping table stays in memory only, and `unmask` restores the
originals in whatever the external service answered. Public (attacker) IPs are left alone because they are the
evidence being analyzed.

Masking fails closed: it has no broad try/except, so an unexpected error aborts the analysis instead of letting
unmasked text slip through.
"""

import ipaddress
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache

PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
DEFAULT_INTERNAL_DOMAINS = ("omnisync.io", "omnisync.local")
INTERNAL_DOMAINS_ENV = "OMNISYNC_INTERNAL_DOMAINS"

EMAIL_KIND = "USER_EMAIL"
DOMAIN_KIND = "INTERNAL_DOMAIN"
IP_KIND = "INTERNAL_IP"

EMAIL_PATTERN = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
PLACEHOLDER_PATTERN = re.compile(rf"\[(?:{IP_KIND}|{EMAIL_KIND}|{DOMAIN_KIND})_\d+\]")


def configured_internal_domains() -> tuple[str, ...]:
    raw_domains = os.getenv(INTERNAL_DOMAINS_ENV, "")
    domains = tuple(domain.strip().lower().strip(".") for domain in raw_domains.split(",") if domain.strip())
    return domains or DEFAULT_INTERNAL_DOMAINS


@lru_cache(maxsize=8)
def compile_domain_pattern(domains: tuple[str, ...]) -> re.Pattern | None:
    if not domains:
        return None
    alternatives = "|".join(re.escape(domain) for domain in sorted(domains, key=len, reverse=True))
    # The second lookbehind stops a match from starting in the middle of a dotted run ("a.b.c.d..."), which would
    # otherwise rescan the whole run from every label (quadratic time).
    return re.compile(rf"(?<![\w-])(?<![\w-]\.)(?:[A-Za-z0-9-]+\.)*(?:{alternatives})(?![\w-])", re.IGNORECASE)


def is_internal_ip(raw_ip: str) -> bool:
    try:
        address = ipaddress.IPv4Address(raw_ip)
    except ValueError:
        return False
    return any(address in network for network in PRIVATE_NETWORKS)


@dataclass(frozen=True)
class MaskingResult:
    masked_text: str
    mapping: dict[str, str]
    masker: "SensitiveDataMasker"

    @property
    def masked_item_count(self) -> int:
        return len(self.mapping)

    def unmask(self, text: str) -> str:
        return self.masker.unmask(text)


@dataclass
class SensitiveDataMasker:
    """Holds one analysis session's placeholder <-> original mapping."""

    internal_domains: tuple[str, ...] = field(default_factory=configured_internal_domains)
    _token_by_key: dict[tuple[str, str], str] = field(default_factory=dict, init=False, repr=False)
    _original_by_token: dict[str, str] = field(default_factory=dict, init=False, repr=False)
    _counters: dict[str, int] = field(default_factory=dict, init=False, repr=False)

    @property
    def mapping(self) -> dict[str, str]:
        """Placeholder -> original value. Sensitive: never log or persist it."""
        return dict(self._original_by_token)

    def mask(self, text: str) -> str:
        masked = EMAIL_PATTERN.sub(lambda match: self._token_for(EMAIL_KIND, match.group(), match.group().lower()), text)
        if domain_pattern := compile_domain_pattern(self.internal_domains):
            masked = domain_pattern.sub(
                lambda match: self._token_for(DOMAIN_KIND, match.group(), match.group().lower()), masked
            )
        return IPV4_PATTERN.sub(self._mask_ip_match, masked)

    def unmask(self, text: str) -> str:
        """Put originals back; placeholders this session never issued are left untouched."""
        return PLACEHOLDER_PATTERN.sub(lambda match: self._original_by_token.get(match.group(), match.group()), text)

    def _mask_ip_match(self, match: re.Match) -> str:
        raw_ip = match.group()
        return self._token_for(IP_KIND, raw_ip, str(ipaddress.IPv4Address(raw_ip))) if is_internal_ip(raw_ip) else raw_ip

    def _token_for(self, kind: str, original: str, normalized_key: str) -> str:
        key = (kind, normalized_key)
        if (token := self._token_by_key.get(key)) is not None:
            return token
        self._counters[kind] = self._counters.get(kind, 0) + 1
        token = f"[{kind}_{self._counters[kind]}]"
        self._token_by_key[key] = token
        self._original_by_token[token] = original
        return token


def mask_sensitive_data(text: str, masker: SensitiveDataMasker | None = None) -> MaskingResult:
    """Pseudonymize `text`; pass the same `masker` to share one mapping across several texts."""
    active_masker = masker or SensitiveDataMasker()
    masked_text = active_masker.mask(str(text))
    return MaskingResult(masked_text=masked_text, mapping=active_masker.mapping, masker=active_masker)
