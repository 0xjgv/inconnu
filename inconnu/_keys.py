"""Cached classification of column and JSON keys shared across detectors."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple

CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

KEYWORD = (
    r"(?:passphrase|passw(?:or)?d|passwd|pwd|pass|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key"
    r"|account[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|auth[_-]?key|client[_-]?secret|credentials?"
    r"|session(?:[_-]?(?:id|key))?|cookie|signature)"
)
SECRET_KEY = re.compile(rf"(?:^|[^a-z0-9])(?:{KEYWORD}|authorization)$")
SESSION_KEY = re.compile(
    r"(?i)(?:^|[_.-])(?:session|sessionid|jsessionid|phpsessid|connect\.sid|asp\.net_sessionid)$"
)
ID_KEY = re.compile(
    r"(?i)(?:^|[^a-z])(?:id|ids|uuid|guid|hash|digest|checksum|etag|fingerprint|sha\d*|version|trace|span)$"
)
OBJECT_PREFIXES = {
    "payment_intent": "pi_",
    "customer": "cus_",
    "request": "req_",
    "event": "evt_",
}
NAME_KEY = re.compile(
    r"(?i)^(?:(?:full|first|last|given|family|display|user|sur|contact|author|owner|assignee|reporter)_?)?name$"
    r"|^(?:author|assignee|reporter|owner|contact)$"
)
COMPANY_KEY = re.compile(
    r"(?i)^(?:company|organi[sz]ation|org|tenant|vendor|employer)(?:_?name)?$"
)
TEAM_COLUMN = re.compile(
    r"(?:teams?|groups?|squads?)(?:_(?:name|display_name|slug|handle|type))?"
)
COMPANY_PARENTS = frozenset(
    {
        "companies",
        "company",
        "organizations",
        "organization",
        "organisation",
        "org",
        "tenants",
        "tenant",
        "vendors",
        "vendor",
        "employer",
    }
)
SINGLE_NAME_PREFIXES = frozenset({"first", "last", "given", "family", "sur"})
PHONE_KEY = re.compile(r"(?i)(?:phone|mobile|cell|tel|fax|msisdn)")
SSN_KEY = re.compile(r"(?i)(?:ssn|social_?security)")
CARD_KEY = re.compile(
    r"(?i)(?:card|ccn|(?<![a-z])pan(?![a-z])|credit|visa|mastercard|amex|(?<![a-z])cc[_-]?(?:num|number|no))"
)
NON_CARD_KEY = re.compile(
    r"(?i)(?:^|[^a-z])(?:id|ids|count|number|num|line|row|index|size|len|length|port|year|timestamp|ts|epoch)$"
)
# Only cache short identifier-shaped column names (letters, '_', '.', '-'); never cache raw keys
# with digits, '@', spaces, or >40 chars so JSON dict keys holding PII/secrets are never retained.
_CACHEABLE_KEY = re.compile(r"[A-Za-z_.-]{1,40}")


class KeyInfo(NamedTuple):
    is_secret: bool
    is_cookie: bool
    is_set_cookie: bool
    is_id: bool
    object_prefix: str | None
    person_skip: bool
    is_assignee_type: bool
    is_name: bool
    is_named_col: bool
    is_single_name_part: bool
    is_phone: bool
    is_ssn: bool
    is_card: bool
    is_non_card: bool


NO_KEY = KeyInfo(
    False,
    False,
    False,
    False,
    None,
    False,
    False,
    False,
    False,
    False,
    False,
    False,
    False,
    False,
)


def _classify_key_uncached(key: str) -> KeyInfo:
    # Secret / cookie / object / ID classification
    component = key.rsplit(".", 1)[-1]
    snake_comp = CAMEL.sub("_", component).lower()
    is_secret = 0 < len(component) <= 64 and bool(
        SECRET_KEY.search(snake_comp) or SESSION_KEY.search(key)
    )
    lower_key = key.lower()
    cookie_norm = lower_key.replace("_", "-")
    is_cookie = cookie_norm in {"cookie", "set-cookie"}
    is_set_cookie = lower_key != "cookie" and is_cookie

    snake_full = CAMEL.sub("_", key)
    is_id = bool(ID_KEY.search(snake_full))
    object_prefix = OBJECT_PREFIXES.get(snake_comp)

    # Person key classification
    person_lower = lower_key if lower_key == key else snake_full.lower()
    parts = person_lower.split(".")
    leaf = parts[-1]
    person_skip = bool(
        TEAM_COLUMN.fullmatch(leaf)
        or (
            leaf in {"name", "slug", "handle", "display_name"}
            and len(parts) > 1
            and TEAM_COLUMN.fullmatch(parts[-2])
        )
        or (leaf == "name" and len(parts) > 1 and parts[-2] in COMPANY_PARENTS)
        or COMPANY_KEY.search(leaf)
    )
    is_assignee_type = leaf == "assignee_type"
    is_name = not person_skip and bool(NAME_KEY.match(leaf))
    is_named_col = is_name and leaf != "name"
    is_single_name_part = (
        is_name and leaf.removesuffix("name").rstrip("_") in SINGLE_NAME_PREFIXES
    )

    # PII key classification
    is_phone = bool(PHONE_KEY.search(key))
    is_ssn = bool(SSN_KEY.search(key))
    is_card = bool(CARD_KEY.search(key))
    is_non_card = not is_card and bool(NON_CARD_KEY.search(snake_full))

    return KeyInfo(
        is_secret=is_secret,
        is_cookie=is_cookie,
        is_set_cookie=is_set_cookie,
        is_id=is_id,
        object_prefix=object_prefix,
        person_skip=person_skip,
        is_assignee_type=is_assignee_type,
        is_name=is_name,
        is_named_col=is_named_col,
        is_single_name_part=is_single_name_part,
        is_phone=is_phone,
        is_ssn=is_ssn,
        is_card=is_card,
        is_non_card=is_non_card,
    )


@lru_cache(maxsize=2048)
def _classify_key_cached(key: str) -> KeyInfo:
    return _classify_key_uncached(key)


def classify_key(key: str | None) -> KeyInfo:
    if not key:
        return NO_KEY
    if _CACHEABLE_KEY.fullmatch(key) is not None:
        return _classify_key_cached(key)
    return _classify_key_uncached(key)
