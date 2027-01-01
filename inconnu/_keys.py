"""Classification of column and JSON keys shared across detectors."""

from __future__ import annotations

import re
from typing import NamedTuple

CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

KEYWORD = (
    r"(?:aws[_-]?access[_-]?key[_-]?id|(?<![a-z0-9])pgpassword|passphrase|passw(?:or)?d|passwd|pwd|pass|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key"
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
PHONE_KEY = re.compile(
    r"(?i)(?:phone|mobile|msisdn|(?<![a-z])(?:tel|fax|cell)(?![a-z]))"
)
SSN_KEY = re.compile(r"(?i)(?:ssn|social_?security)")
CARD_KEY = re.compile(
    r"(?i)(?:card|ccn|(?<![a-z])pan(?![a-z])|credit|visa|mastercard|amex|(?<![a-z])cc[_-]?(?:num|number|no))"
)
NON_CARD_KEY = re.compile(
    r"(?i)(?:^|[^a-z])(?:id|ids|count|number|num|line|row|index|size|len|length|port|year|timestamp|ts|epoch)$"
)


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


def _classify_key_compute(key: str) -> KeyInfo:
    is_lower = key.islower()
    lower_key = key if is_lower else key.lower()
    snake_full = key if is_lower else CAMEL.sub("_", key)
    if "." in key:
        component = key.rsplit(".", 1)[-1]
        snake_comp = component if is_lower else CAMEL.sub("_", component).lower()
    else:
        component = key
        snake_comp = snake_full if is_lower else snake_full.lower()

    is_secret = 0 < len(component) <= 64 and bool(
        SECRET_KEY.search(snake_comp) or SESSION_KEY.search(key)
    )
    comp_lower = component if is_lower else component.lower()
    is_cookie = comp_lower.replace("_", "-") in {"cookie", "set-cookie"}
    is_set_cookie = is_cookie and comp_lower != "cookie"

    is_id = bool(ID_KEY.search(snake_full))
    object_prefix = OBJECT_PREFIXES.get(snake_comp)

    person_lower = lower_key if is_lower else snake_full.lower()
    if "." in person_lower:
        parts = person_lower.split(".")
        leaf, parent = parts[-1], parts[-2]
        person_skip = bool(
            TEAM_COLUMN.fullmatch(leaf)
            or (
                leaf in {"name", "slug", "handle", "display_name"}
                and TEAM_COLUMN.fullmatch(parent)
            )
            or (
                leaf == "name"
                and (
                    parent in COMPANY_PARENTS
                    or COMPANY_KEY.fullmatch(parent) is not None
                )
            )
            or COMPANY_KEY.search(leaf)
        )
    else:
        leaf = person_lower
        person_skip = bool(TEAM_COLUMN.fullmatch(leaf) or COMPANY_KEY.search(leaf))

    is_assignee_type = leaf == "assignee_type"
    is_name = not person_skip and bool(NAME_KEY.match(leaf))
    is_named_col = is_name and leaf != "name"
    is_single_name_part = (
        is_name and leaf.removesuffix("name").rstrip("_") in SINGLE_NAME_PREFIXES
    )

    is_phone = bool(PHONE_KEY.search(snake_comp))
    is_ssn = bool(SSN_KEY.search(component))
    is_card = bool(CARD_KEY.search(component))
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


# Precomputed read-only map of common column names (never mutated at runtime).
_STATIC_KEYS: dict[str, KeyInfo] = {
    k: _classify_key_compute(k)
    for k in (
        "id",
        "uuid",
        "name",
        "full_name",
        "first_name",
        "last_name",
        "display_name",
        "username",
        "user_name",
        "user_id",
        "email",
        "phone",
        "phone_number",
        "mobile",
        "tel",
        "card",
        "card_number",
        "pan",
        "ssn",
        "iban",
        "ip",
        "ip_address",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "access_token",
        "client_secret",
        "session_id",
        "cookie",
        "set-cookie",
        "authorization",
        "author",
        "owner",
        "assignee",
        "assignee_type",
        "reporter",
        "contact",
        "company",
        "company_name",
        "organization",
        "org",
        "team",
        "payment_intent",
        "customer",
        "customer_id",
        "request_id",
        "event_id",
        "project_id",
        "trace_id",
        "span_id",
        "order_id",
        "status",
        "type",
        "value",
        "url",
        "text",
        "body",
        "message",
        "title",
        "description",
        "comment",
        "note",
        "hash",
        "digest",
        "version",
        "branch",
        "path",
        "file",
        "line",
        "count",
        "size",
        "created_at",
        "updated_at",
    )
}


def classify_key(key: str | None) -> KeyInfo:
    if not key:
        return NO_KEY
    return _STATIC_KEYS.get(key) or _classify_key_compute(key)


def is_secret_key(key: str | None) -> bool:
    if not key:
        return False
    if (info := _STATIC_KEYS.get(key)) is not None:
        return info.is_secret
    component = key.rsplit(".", 1)[-1] if "." in key else key
    if not 0 < len(component) <= 64:
        return False
    snake_comp = component if component.islower() else CAMEL.sub("_", component).lower()
    return bool(SECRET_KEY.search(snake_comp) or SESSION_KEY.search(key))
