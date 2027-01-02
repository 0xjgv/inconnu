"""PII detectors: regex candidates confirmed by validators (Luhn, IBAN mod-97, ipaddress, phonenumbers)."""

from __future__ import annotations

import ipaddress
import re
import unicodedata

from phonenumbers import (
    NumberParseException,
    is_possible_number,
    is_valid_number,
    parse,
)
from phonenumbers.phonemetadata import PhoneMetadata

from ._keys import (
    CARD_KEY as CARD_KEY,
)
from ._keys import (
    PHONE_KEY as PHONE_KEY,
)
from ._keys import (
    SSN_KEY as SSN_KEY,
)
from ._keys import (
    KeyInfo,
    classify_key,
)
from .credentials import url_password_candidates

_PUNYCODE_TLD = r"[Xx][Nn]--[A-Za-z0-9-]{0,58}[A-Za-z0-9]"
EMAIL = re.compile(
    r"(?<![\w.%+/-])[\w.%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    rf"(?:{_PUNYCODE_TLD}|[A-Za-z]{{2,24}})\b"
)
# Vowel signs and accents that \w leaves out. The planes past U+FFFF would add 60 ms to import.
_MARKS = "".join(
    c
    for c in map(chr, range(0x300, 0x10000))
    if unicodedata.category(c) in ("Mn", "Mc")
)
# Unspaced scripts run straight into an address, so only ASCII characters bound it.
# Latin, Greek and Cyrillic are spaced, so a TLD mixing their letters is read whole.
_EMAIL_UNICODE = re.compile(
    rf"(?<![A-Za-z0-9_.%+/-])[\w.%+{_MARKS}-]{{1,64}}@"
    rf"(?:[^\W_](?:(?:[^\W_]|[{_MARKS}-]){{0,61}}(?:[^\W_]|[{_MARKS}]))?\.)+"
    rf"(?:[A-Za-z\u00c0-\u02af\u0370-\u052f\u1e00-\u1eff]{{2,24}}(?![\w{_MARKS}-]|[\w.%+-]{{0,64}}@)"
    rf"|(?:{_PUNYCODE_TLD}|[A-Za-z]{{2,24}})(?![A-Za-z0-9_\u00c0-\u02af\u1e00-\u1eff{_MARKS}])"
    rf"|(?:[^\W\d_A-Za-z]|[{_MARKS}]){{2,24}}"
    rf"|(?:[^\W\d_]|[{_MARKS}]){{2,24}}(?![A-Za-z0-9_]))"
)
# A plus or 00 prefix, then digit groups split by one separator each; contiguous runs only after a prefix.
PHONE = re.compile(
    r"(?<![\w+/.:-])(?:(?:\+|00[ .-]?)\d{1,4}[ .-]?(?:\(\d{1,5}\)[ .-]?)?\d{1,12}(?:[ .-]\d{1,10}){0,5}"
    r"|\(\d{1,5}\)[ .-]?\d{3,10}(?:[ .-]\d{1,10}){0,4}|\d{1,5}(?:[ .-]\d{1,10}){1,5}|0\d{8,11})"
    r"(?:\s?(?:x|ext\.?)\s?\d{1,6})?(?![\w/:-]|\.\d)"
)
EXTENSION = re.compile(r"(?:\s?(?:x|ext\.?)\s?|;ext=)\d{1,6}$", re.IGNORECASE)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
_IBAN_HINT = re.compile(r"[A-Z]{2}\d{2}")
_CARD_UNICODE_SPACES = r"\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000"
_CARD_UNICODE_SEPARATOR = re.compile(rf"[{_CARD_UNICODE_SPACES}]")
CARD = re.compile(
    rf"(?<![\w.+-])\d(?:[ {_CARD_UNICODE_SPACES}-]?\d){{11,18}}(?![\w-]|\.\d)"
)
_CARD_ASCII = re.compile(
    r"(?<![A-Za-z0-9_.+-])[0-9](?:[ -]?[0-9]){11,18}(?![A-Za-z0-9_-]|\.[0-9])"
)
_PHONE_ASCII = re.compile(
    r"(?<![A-Za-z0-9_+/.:-])(?:(?:\+|00[ .-]?)[0-9]{1,4}[ .-]?(?:\([0-9]{1,5}\)[ .-]?)?[0-9]{1,12}(?:[ .-][0-9]{1,10}){0,5}"
    r"|\([0-9]{1,5}\)[ .-]?[0-9]{3,10}(?:[ .-][0-9]{1,10}){0,4}|[0-9]{1,5}(?:[ .-][0-9]{1,10}){1,5}|0[0-9]{8,11})"
    r"(?:[ \t]?(?:x|ext\.?)[ \t]?[0-9]{1,6})?(?![A-Za-z0-9_/:-]|\.[0-9])"
)
SSN = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
_SSN_ASCII = re.compile(r"(?<![0-9-])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9-])")
_SSN_HINT = re.compile(r"-\d\d-\d{4}")
_SSN_HINT_ASCII = re.compile(r"-[0-9]{2}-[0-9]{4}")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV4_ASCII = re.compile(
    r"(?<![A-Za-z0-9_.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![A-Za-z0-9_]|\.[0-9])"
)
_IPV4_HINT = re.compile(r"\.[0-9]{1,3}\.[0-9]{1,3}\.")
IPV6 = re.compile(
    r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4})(?:%\w+)?(?![\w:]|\.\d)"
)
_IPV6_HINT = re.compile(r"::|:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}:")
DIGITS = re.compile(r"\D")
_HAS_DIGIT = re.compile(r"\d")
DATE = re.compile(r"\d{4}([-./ ])\d{1,2}\1\d{1,2}|\d{1,2}([-./ ])\d{1,2}\2\d{2,4}")
_RETINA_DOMAIN = re.compile(r"\d+x\.")
_SINGLE_LEAD_DIGIT = re.compile(r"\(?\d(?:\D|$)")
_SINGLE_LEAD_PHONE = re.compile(r"[18][ .-]\(?\d{3}\)?[ .-]")
_NANP_SHAPE = re.compile(r"\(?\d{3}\)?[ .-]?\d{3}[ .-]\d{4}")

_PHONE_FIELD = (
    r"(?:(?:phone|telephone)(?:[_ -]+number)?|"
    r"(?:mobile|cell)(?:[_ -]+(?:phone|number))?|tel|fax|msisdn)"
)
PHONE_FIELD = re.compile(_PHONE_FIELD, re.IGNORECASE)
_PHONE_HINT = re.compile(r"phone|mobile|cell|tel|fax|msisdn")
_LABELED_PHONE_BODY = (
    r"(?:"
    r"(?:(?:\+|00-?)?(?:\([0-9]{1,5}\)-?[0-9]{1,12}|[0-9]{1,5}(?:\([0-9]{1,5}\)-?[0-9]{1,12})?)(?:-(?:\([0-9]{1,5}\)|[0-9]{1,12})){1,6}"
    r"|(?:\+|00\.?)?(?:\([0-9]{1,5}\)\.?[0-9]{1,12}|[0-9]{1,5})(?:\.(?:\([0-9]{1,5}\)|[0-9]{1,12})){1,6}"
    r"|(?:\+|00 ?)?(?:\([0-9]{1,5}\)[0-9]{0,12}|[0-9]{1,5})(?: (?:\([0-9]{1,5}\)[0-9]{0,12}|[0-9]{1,12})){1,6}(?:-[0-9]{1,12}){0,5})"
    r"(?:(?:[ \t]?(?:x|ext\.?)[ \t]?|;ext=)[0-9]{1,6})?(?![A-Za-z0-9_/:-]|\.[0-9])"
    r"|\+?[0-9]{7,15}(?:(?:[ \t]?(?:x|ext\.?)[ \t]?|;ext=)[0-9]{1,6})?(?![A-Za-z0-9_-]|\.[0-9])"
    r")"
)
LABELED_PHONE = re.compile(
    rf"(?<![A-Za-z0-9_-]){_PHONE_FIELD}(?:[ \t]*[:=][ \t]*|://)"
    rf"""["'`]?({_LABELED_PHONE_BODY})""",
    re.IGNORECASE,
)
_CARD_CONTEXT_BEFORE = re.compile(
    r"(?i)(?:\b(?:card|ccn|pan|credit|visa|mastercard|amex|paid\s+with|billed\s+to|charged\s+to)\b[\s:=#-]{1,8})$"
)
_CARD_CONTEXT_AFTER = re.compile(r"(?i)[ \t]+exp(?:ires?|iry)?[\s:=]+\d{2}/\d{2,4}\b")

# National formats that start with a trunk 0; US numbers are tried first.
NATIONAL_REGIONS = (
    "GB",
    "DE",
    "FR",
    "ES",
    "IT",
    "NL",
    "CH",
    "AT",
    "BE",
    "IE",
    "SE",
    "AU",
    "PL",
    "BR",
    "IN",
)
_LUHN_DOUBLE = (0, 2, 4, 6, 8, 1, 3, 5, 7, 9)
# Dotted PANs use standard card group widths (4.4.4, 4.4.4.4, 4.4.4.4.3, 4.6.5, 4.6.4, 4.4.5),
# excluding decimals, IP-like runs (1-3 digit octets), and dotted version strings.
_CARD_DOTTED = re.compile(
    r"(?<![\w.+-])"
    r"(?:\d{4}\.\d{4}\.\d{4}(?:\.\d{4}\.\d{1,3}|\.\d{1,4}|\d?)|\d{4}\.\d{6}\.\d{4,5})"
    r"(?![\w-]|\.\d)"
)
_CARD_DOTTED_ASCII = re.compile(
    r"(?<![A-Za-z0-9_.+-])"
    r"(?:[0-9]{4}\.[0-9]{4}\.[0-9]{4}(?:\.[0-9]{4}\.[0-9]{1,3}|\.[0-9]{1,4}|[0-9]?)|[0-9]{4}\.[0-9]{6}\.[0-9]{4,5})"
    r"(?![A-Za-z0-9_-]|\.[0-9])"
)
_EMAIL_DOMAIN_CHARS = re.compile(r"[A-Za-z0-9.-]*")
_EMAIL_UNICODE_DOMAIN_CHARS = re.compile(rf"[\w.{_MARKS}-]*")
_DOC_BEFORE = re.compile(
    r"(?i)\b(?:example|placeholder|documentation|sample)[ \t:=\x22\x27\x60]+$"
)
_DOC_AFTER = re.compile(
    r"(?i)[ \t\x22\x27\x60]*(?:in quotes[ \t]+)?(?:is[ \t]+)?(?:documentation|docs)\b"
)
_RFC2606_EMAIL_DOMAINS = frozenset({"example.com", "example.net", "example.org"})
_RFC5737_IPV4_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")
_FREE_TEXT_KEYS = frozenset(
    {"text", "body", "message", "description", "comment", "note", "title"}
)


def _has_doc_context(text: str, start: int, end: int) -> bool:
    return bool(
        _DOC_BEFORE.search(text, max(0, start - 48), start)
        or _DOC_AFTER.match(text, end, min(len(text), end + 48))
    )


_NON_ZERO_DOTTED_SHAPES = frozenset(
    {
        (3, 3, 4),  # US 415.823.5025, IT mobile 347.123.4567, IN mobile 982.011.2345
        (3, 3, 3),  # ES 612.345.678, PL 501.234.567
        (3, 2, 2, 2),  # ES 612.34.56.78
        (2, 3, 2, 2),  # ES 91.234.56.78, PL 22.123.45.67
        (3, 2, 2, 3),  # IT mobile 347.12.34.567
        (2, 5, 4),  # BR mobile 11.98765.4321
        (2, 4, 4),  # BR landline 21.2345.6789
    }
)
_NON_ZERO_DOTTED_REGIONS = frozenset({"ES", "IT", "PL", "BR", "IN"})


def _build_region_length_index() -> dict[tuple[bool, int], tuple[str, ...]]:
    """Index NATIONAL_REGIONS by (starts_with_zero, total_digit_count) from phonenumbers metadata."""
    # For numbers not starting with 0, try trunkless / common non-0 regions first to minimize parses.
    non_zero_order = (
        "ES",
        "IT",
        "PL",
        "BR",
        "IN",
        "GB",
        "DE",
        "FR",
        "NL",
        "CH",
        "AT",
        "BE",
        "IE",
        "SE",
        "AU",
    )
    index: dict[tuple[bool, int], list[str]] = {}
    for leading_zero, regions in ((True, NATIONAL_REGIONS), (False, non_zero_order)):
        for region in regions:
            meta = PhoneMetadata.metadata_for_region(region)
            if meta is None:
                continue
            pl = set(meta.general_desc.possible_length)
            trunk = meta.national_prefix or ""
            cc_len = len(str(meta.country_code))
            for n in range(7, 16):
                ok = n in pl or (n - cc_len) in pl
                if leading_zero and trunk == "0" and (n - 1) in pl:
                    ok = True
                if ok:
                    index.setdefault((leading_zero, n), []).append(region)
    return {k: tuple(v) for k, v in index.items()}


_REGIONS_BY_LEN = _build_region_length_index()


def _iter_emails(text: str, is_ascii: bool):
    pattern = EMAIL if is_ascii else _EMAIL_UNICODE
    domain_chars = _EMAIL_DOMAIN_CHARS if is_ascii else _EMAIL_UNICODE_DOMAIN_CHARS
    if len(text) <= 200:
        yield from pattern.finditer(text)
        return
    # Scan bounded windows around each '@', expanding across the full domain so long domains never truncate.
    pos = 0
    seen_end = 0
    n = len(text)
    while (at := text.find("@", pos)) != -1:
        win_start = max(seen_end, at - 66)
        dom_end = domain_chars.match(text, at + 1).end()
        win_end = min(n, dom_end + 1)
        for m in pattern.finditer(text, win_start, win_end):
            if m.start() >= seen_end:
                seen_end = m.end()
                yield m
        pos = max(at + 1, seen_end)


def _merge_intervals(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if len(spans) <= 1:
        return spans
    spans.sort()
    merged = [spans[0]]
    for s, e in spans[1:]:
        if s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return merged


def _collect(
    text: str,
    lower: str,
    has_upper: bool,
    key: str | None,
    key_info: KeyInfo,
    out: list[tuple],
    url_pw_spans: list[tuple[int, int]] | None = None,
    is_ascii: bool | None = None,
    is_alnum: bool | None = None,
) -> None:
    """Append PII candidates to out."""
    n_text = len(text)
    if is_ascii is None:
        is_ascii = text.isascii()
    # Fast path for single ASCII alphanumeric tokens (no @, :, ., -, +, (, space, =).
    if is_ascii and (text.isalnum() if is_alnum is None else is_alnum):
        if text.isdigit():
            if n_text < 7:
                return
            if key_info.is_phone and (conf := _phone(text, True)):
                out.append((0, n_text, "PHONE", conf, "phonenumbers"))
            if 12 <= n_text <= 19:
                conf = _card(
                    text, key_info.is_card, text, 0, n_text, key_info.is_non_card
                )
                if conf:
                    out.append((0, n_text, "CARD", conf, "luhn"))
                    if conf >= 0.9:
                        return
            if (
                n_text == 9
                and key_info.is_ssn
                and _ssn(f"{text[:3]}-{text[3:5]}-{text[5:]}")
            ):
                out.append((0, n_text, "SSN", 0.9, "regex"))
                return
            if not key_info.is_phone and (
                (text.startswith("00") and 7 <= n_text <= 15)
                or (text[0] == "0" and 9 <= n_text <= 12)
            ):
                conf = _phone(text, False)
                if conf:
                    out.append((0, n_text, "PHONE", conf, "phonenumbers"))
            return
        # Mixed alphanumeric token: only an unspaced IBAN can match.
        if (
            has_upper
            and 15 <= n_text <= 34
            and text[0].isupper()
            and text[1].isupper()
            and text[2].isdigit()
            and text[3].isdigit()
            and IBAN.fullmatch(text) is not None
            and _iban(text)
        ):
            out.append((0, n_text, "IBAN", 0.95, "mod97"))
        return

    has_at = "@" in text
    has_colon = ":" in text
    has_digit = _HAS_DIGIT.search(text) is not None
    if not has_at and not has_digit and not has_colon:
        return

    free_text = key is None or key.rsplit(".", 1)[-1].lower() in _FREE_TEXT_KEYS
    if has_at:
        if url_pw_spans is None:
            url_passwords = (
                [u.span("s") for u in url_password_candidates(text)]
                if "://" in text
                else ()
            )
        else:
            url_passwords = url_pw_spans
        for m in _iter_emails(text, is_ascii):
            val = m.group()
            at_idx = val.find("@")
            local, domain = val[:at_idx], val[at_idx + 1 :]
            if (local == "git" and text[m.end() : m.end() + 1] == ":") or (
                _RETINA_DOMAIN.match(domain)
            ):
                continue
            if url_passwords and any(
                s < m.end() and m.start() < e for s, e in url_passwords
            ):
                continue
            if (
                free_text
                and domain.lower() in _RFC2606_EMAIL_DOMAINS
                and _has_doc_context(text, m.start(), m.end())
            ):
                continue
            out.append((m.start(), m.end(), "EMAIL", 0.95, "regex"))

    if has_colon and _IPV6_HINT.search(text) is not None:
        for m in IPV6.finditer(text):
            val = m.group()
            groups = val.split("%", 1)[0].split(":")
            if (len(groups) >= 4 or max(map(len, groups)) >= 3) and _ipv6(val):
                out.append((m.start(), m.end(), "IP", 0.9, "ipaddress"))

    if not has_digit:
        return

    has_dot = "." in text
    if n_text < 7 and not has_dot:
        return
    if is_ascii:
        tc = text.count
        digits = (
            tc("0")
            + tc("1")
            + tc("2")
            + tc("3")
            + tc("4")
            + tc("5")
            + tc("6")
            + tc("7")
            + tc("8")
            + tc("9")
        )
    else:
        digits = len(DIGITS.sub("", text))
    if digits < 4:
        return

    covered: list[tuple[int, int]] = []
    if has_dot and _IPV4_HINT.search(text) is not None:
        ipv4_pat = _IPV4_ASCII if is_ascii else IPV4
        for m in ipv4_pat.finditer(text):
            conf = _ipv4(m.group())
            if conf:
                s, e = m.start(), m.end()
                covered.append((s, e))
                if (
                    free_text
                    and m.group().startswith(_RFC5737_IPV4_PREFIXES)
                    and _has_doc_context(text, s, e)
                ):
                    continue
                out.append((s, e, "IP", conf, "ipaddress"))

    if digits < 7:  # every remaining type needs 7+ digits
        return

    has_dash = "-" in text
    if (
        has_dash
        and (_SSN_HINT_ASCII if is_ascii else _SSN_HINT).search(text) is not None
    ):
        ssn_pat = _SSN_ASCII if is_ascii else SSN
        for m in ssn_pat.finditer(text):
            if _ssn(m.group()):
                s, e = m.start(), m.end()
                covered.append((s, e))
                out.append((s, e, "SSN", 0.9, "regex"))

    if has_upper and _IBAN_HINT.search(text) is not None:
        for m in IBAN.finditer(text):
            if _iban(m.group()):
                s, e = m.start(), m.end()
                covered.append((s, e))
                out.append((s, e, "IBAN", 0.95, "mod97"))

    card_key = key_info.is_card
    if digits >= 12:
        non_card_key = key_info.is_non_card
        card_pat = _CARD_ASCII if is_ascii else CARD
        pos = 0
        while (m := card_pat.search(text, pos)) is not None:
            s, e = m.span()
            pos = e
            conf = _card(m.group(), card_key, text, s, e, non_card_key)
            if not conf and not is_ascii:
                boundaries = list(_CARD_UNICODE_SEPARATOR.finditer(text, s, e))
                for boundary in reversed(boundaries):
                    cut = boundary.start()
                    if conf := _card(text[s:cut], card_key, text, s, cut, non_card_key):
                        e = pos = cut
                        break
                if not conf and boundaries:
                    pos = boundaries[0].end()
                    continue
            if conf:
                if conf >= 0.9:
                    covered.append((s, e))
                out.append((s, e, "CARD", conf, "luhn"))
        if has_dot:
            dotted_pat = _CARD_DOTTED_ASCII if is_ascii else _CARD_DOTTED
            for m in dotted_pat.finditer(text):
                s, e = m.span()
                if conf := _card(m.group(), card_key, text, s, e, non_card_key):
                    if conf >= 0.9:
                        covered.append((s, e))
                    out.append((s, e, "CARD", conf, "luhn"))

    phone_key = key_info.is_phone
    merged_cov: tuple[tuple[int, int], ...] | list[tuple[int, int]] | None = None
    # PHONE regex requires either a phone separator/prefix (+, (, space, ., -) or a leading 0.
    if phone_key or (
        (not text.isdigit() or text[0] == "0")
        and (
            has_dash
            or has_dot
            or " " in text
            or "+" in text
            or "(" in text
            or "0" in text
        )
    ):
        if covered and not phone_key:
            merged_cov = _merge_intervals(covered)
        cov_i = 0
        cov_n = len(merged_cov) if merged_cov else 0
        phone_pat = _PHONE_ASCII if is_ascii else PHONE
        for m in phone_pat.finditer(text):
            s, e = m.start(), m.end()
            if e - s < 7:
                continue
            val = m.group()
            if e - s == 10 and val[4] == "-" and val[7] == "-":
                continue  # ISO YYYY-MM-DD date
            if cov_n:
                while cov_i < cov_n and merged_cov[cov_i][1] <= s:
                    cov_i += 1
                if (
                    cov_i < cov_n
                    and merged_cov[cov_i][0] <= s
                    and e <= merged_cov[cov_i][1]
                ):
                    continue
            conf = _phone(val, phone_key)
            if conf:
                out.append((s, e, "PHONE", conf, "phonenumbers"))

    if (has_colon or "=" in text) and _PHONE_HINT.search(lower) is not None:
        if covered and merged_cov is None:
            merged_cov = _merge_intervals(covered)
        cov_i = 0
        cov_n = len(merged_cov) if merged_cov else 0
        for labeled in LABELED_PHONE.finditer(text):
            start, end = labeled.span(1)
            if cov_n:
                while cov_i < cov_n and merged_cov[cov_i][1] <= start:
                    cov_i += 1
                if (
                    cov_i < cov_n
                    and merged_cov[cov_i][0] <= start
                    and end <= merged_cov[cov_i][1]
                ):
                    continue
            if conf := _phone(labeled.group(1), True):
                out.append((start, end, "PHONE", conf, "phonenumbers"))

    if key and (phone_key or key_info.is_ssn or card_key):
        stripped = text.strip()
        signed = stripped.startswith(("+", "-"))
        magnitude = stripped[1:] if signed else stripped
        if magnitude.isdecimal():  # a bare number needs column context
            start = text.index(stripped)
            end = start + len(stripped)
            if phone_key and (conf := _phone(magnitude, True)):
                out.append((start, end, "PHONE", conf, "phonenumbers"))
            elif (
                len(magnitude) == 9
                and key_info.is_ssn
                and _ssn(f"{magnitude[:3]}-{magnitude[3:5]}-{magnitude[5:]}")
            ):
                out.append((start, end, "SSN", 0.9, "regex"))
            elif signed and card_key and (conf := _card(magnitude, True)):
                out.append((start, end, "CARD", conf, "luhn"))


def find(text: str, key: str | None):
    """Yield (start, end, type, confidence, detector) candidates."""
    out: list[tuple] = []
    lower = text.lower()
    _collect(text, lower, lower != text, key, classify_key(key), out)
    yield from out


def _ipv4(value: str) -> float:
    if not value.isascii():
        return 0.0
    p0, p1, p2, p3 = value.split(".")
    if (
        (len(p0) > 1 and p0[0] == "0")
        or (len(p1) > 1 and p1[0] == "0")
        or (len(p2) > 1 and p2[0] == "0")
        or (len(p3) > 1 and p3[0] == "0")
    ):
        return 0.0
    a, b, c, d = int(p0), int(p1), int(p2), int(p3)
    if a > 255 or b > 255 or c > 255 or d > 255:
        return 0.0
    if a == 127 or a == 255 or (a == 0 and b == 0 and c == 0 and d == 0):
        return 0.0  # localhost, netmasks, 0.0.0.0
    return 0.9


def _ipv6(value: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified)


def _ssn(value: str) -> bool:
    if not value.isascii():
        try:
            value = "".join("-" if c == "-" else str(int(c)) for c in value)
        except ValueError:
            return False
    area, group, serial = value.split("-")
    return (
        area not in ("000", "666")
        and area[0] != "9"
        and group != "00"
        and serial != "0000"
    )


def _iban(value: str) -> bool:
    iban = value.replace(" ", "")
    if not 15 <= len(iban) <= 34:
        return False
    digits = "".join(str(int(c, 36)) for c in iban[4:] + iban[:4])
    return int(digits) % 97 == 1


def luhn(digits: str) -> bool:
    if not digits.isascii():
        if not digits.isdecimal():
            return False
        digits = "".join(str(int(c)) for c in digits)
    total = 0
    double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        total += _LUHN_DOUBLE[d] if double else d
        double = not double
    return total % 10 == 0


def _valid_issuer_length(digits: str, allow_extended: bool) -> bool:
    """Validate ISO/IEC 7812 issuer prefix and exact PAN length."""
    n = len(digits)
    if digits[0] == "4":  # Visa: 13, 16, 19
        return n in (13, 16, 19)
    p2 = int(digits[:2])
    if 51 <= p2 <= 55:  # Mastercard
        return n == 16
    if p2 in (34, 37):  # Amex
        return n == 15
    if p2 in (35, 62, 65):  # JCB, UnionPay, Discover
        return 16 <= n <= 19
    if p2 in (50, 56, 57, 58, 67):  # Maestro
        return 12 <= n <= 19
    if p2 in (36, 38, 39):  # Diners Club
        return (14 <= n <= 19) if allow_extended else (14 <= n <= 16)
    p3 = int(digits[:3])
    if 300 <= p3 <= 305:  # Diners Club Carte Blanche
        return (14 <= n <= 19) if allow_extended else (14 <= n <= 16)
    if 644 <= p3 <= 649:  # Discover
        return 16 <= n <= 19
    p4 = int(digits[:4])
    if 2221 <= p4 <= 2720:  # Mastercard 2-series
        return n == 16
    if p4 == 6011:  # Discover
        return 16 <= n <= 19
    if p4 in (2131, 1800):  # JCB legacy
        return n == 15
    if p4 in (6304, 6390, 604) and digits.startswith(("6304", "6390", "0604")):
        return 12 <= n <= 19
    return False


def _card(
    value: str,
    card_key: bool,
    text: str = "",
    start: int = 0,
    end: int = 0,
    non_card_key: bool = False,
) -> float:
    digits = value if value.isdecimal() else DIGITS.sub("", value)
    if not digits.isascii():
        if not digits.isdecimal():
            return 0.0
        digits = "".join(str(int(c)) for c in digits)
    n = len(digits)
    if not 12 <= n <= 19 or not luhn(digits) or len(set(digits)) < 2:
        return 0.0
    grouped = value != digits  # 4111 1111 ... or 4111-1111-...
    card_ctx = card_key or (
        bool(text)
        and (
            _CARD_CONTEXT_BEFORE.search(text, max(0, start - 24), start) is not None
            or _CARD_CONTEXT_AFTER.match(text, end) is not None
        )
    )
    known = _valid_issuer_length(digits, grouped or card_ctx)
    if not known:
        return 0.6 if card_key else 0.0
    if grouped or card_ctx:
        return 0.95
    if n <= 16 or not non_card_key:
        return 0.6
    return 0.0


def _phone(value: str, phone_key: bool) -> float:
    has_ext = False
    if "x" in value or "X" in value:
        stripped = EXTENSION.sub("", value)
        if stripped != value:
            has_ext = True
            value = stripped
    if _SINGLE_LEAD_DIGIT.match(value) and not (
        phone_key and _SINGLE_LEAD_PHONE.match(value)
    ):
        return 0.0  # ranges like 0-999999: national numbers open with 2+ digits
    is_digits = value.isdigit()
    digits = value if is_digits else DIGITS.sub("", value)
    n_digits = len(digits)
    if not 7 <= n_digits <= 15:
        return 0.0
    if not is_digits and n_digits <= 8 and DATE.fullmatch(value):
        return 0.0
    if value.startswith(("+", "00")):
        try:
            number = parse(
                "+" + value[2:].lstrip(" .-") if value.startswith("00") else value,
                None,
            )
        except NumberParseException:
            return 0.9 if phone_key else 0.0
        if is_valid_number(number):
            return 0.95
        if phone_key:
            return 0.9
        if is_possible_number(number):
            return 0.6
        return 0.0
    if phone_key:
        # Explicit phone columns accept 7-15 non-date digits, including trunkless national formats.
        return 0.9
    if is_digits and value[0] != "0":
        return 0.0  # bare digit runs are IDs, counts and timestamps; a trunk 0 marks a national number
    dotted_non_zero = False
    dotted_lens: tuple[int, ...] = ()
    if not is_digits and not has_ext and "." in value:
        parts = value.split(".")
        if all(p.isdigit() for p in parts):
            dotted_lens = tuple(len(p) for p in parts)
            if digits[0] == "0":
                if len(parts) >= 3 and not (
                    2 <= dotted_lens[0] <= 5
                    and all(2 <= ln <= 4 for ln in dotted_lens[1:])
                ):
                    return 0.0
            else:
                if len(parts) < 3 or dotted_lens not in _NON_ZERO_DOTTED_SHAPES:
                    return 0.0  # decimals, CalVer, build numbers, and IP-like runs
                dotted_non_zero = True
    us = None
    if (n_digits in (7, 10) or (n_digits == 11 and digits[0] == "1")) and (
        not dotted_non_zero or dotted_lens == (3, 3, 4)
    ):
        try:
            us = parse(value, "US")
        except NumberParseException:
            return 0.0
        if is_valid_number(us):
            return 0.9
    if digits[0] == "0" or not is_digits:
        for region in _REGIONS_BY_LEN.get((digits[0] == "0", n_digits), ()):
            if dotted_non_zero and region not in _NON_ZERO_DOTTED_REGIONS:
                continue
            try:
                if is_valid_number(parse(value, region)):
                    return 0.85
            except NumberParseException:
                continue
    if (
        n_digits == 10
        and us is not None
        and _NANP_SHAPE.fullmatch(value)
        and is_possible_number(us)
    ):
        return 0.6  # NANP shape outside allocated ranges (e.g. 555 numbers): uncertain
    return 0.0
