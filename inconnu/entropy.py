"""Unknown secrets: long tokens whose characters look random for their charset.

Hex needs a secret-like key nearby: on its own it is a hash, SHA or fingerprint. Without a key nearby a random
token gets a lower confidence but is still redacted. Thresholds come from evals/.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections import Counter
from importlib.resources import files

from ._keys import (
    CAMEL as CAMEL,
)
from ._keys import (
    ID_KEY as ID_KEY,
)
from ._keys import (
    KEYWORD as KEYWORD,
)
from ._keys import (
    OBJECT_PREFIXES as OBJECT_PREFIXES,
)
from ._keys import (
    KeyInfo,
    classify_key,
)
from .credentials import secret_key as secret_key

# Exact base64/base64url first-2-char prefixes of a valid JSON object '{', array '[',
# or JSON whitespace (' ', '\t', '\n', '\r') followed by valid JSON structure.
BASE64_JSON_START = r"(?:e[wy3]|W[w-z0-7]|I[ACFH]|C[QSVXgiln]|D[QSVX])"
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_SHORT_B64_JSON = re.compile(
    rf"(?<![\w+/-]){BASE64_JSON_START}[A-Za-z0-9+/_-]{{1,17}}={{0,2}}(?![\w+/=-])"
)
_SHORT_B64_HINT = re.compile(
    rf"(?:^|[^A-Za-z0-9+/_-]){BASE64_JSON_START}[A-Za-z0-9+/_-]"
)
_JSON_PREFIX2 = frozenset(
    {
        "ew",
        "ey",
        "e3",
        "Ww",
        "Wx",
        "Wy",
        "Wz",
        "W0",
        "W1",
        "W2",
        "W3",
        "W4",
        "W5",
        "W6",
        "W7",
        "IA",
        "IC",
        "IF",
        "IH",
        "CQ",
        "CS",
        "CV",
        "CX",
        "Cg",
        "Ci",
        "Cl",
        "Cn",
        "DQ",
        "DS",
        "DV",
        "DX",
    }
)
PUBLIC_JSON = frozenset(
    {b"{}", b"[]", b'{"format":"json"}', b'{"format": "json"}', b'{ "format": "json" }'}
)
MAX_JSON_LEN = 16384
UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
HEX = re.compile(r"[0-9a-fA-F]+")
_HAS_DIGIT = re.compile(r"\d")
_HAS_SYM = re.compile(r"[+/_-]")
_OBJ_SUFFIX = re.compile(r"[A-Za-z0-9]{12,}")
POD_NAME = re.compile(
    r"[a-z0-9]+(?:-[a-z0-9]+)*-[456789bcdf]{10}-[bcdfghjklmnpqrstvwxz2456789]{5}"
)
_POD_COLUMNS = re.compile(r"[ \t]+[0-9]+/[0-9]+[ \t]+[A-Z][A-Za-z0-9:]*(?=\s|$)")
# First base64 char of every 3-byte ASCII group (byte < 128 -> sextet 0..31).
_B64_ASCII_LEAD = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef")
LETTER_RUN = re.compile(r"[A-Z]?[a-z]{2,}")
CONSONANTS = re.compile(r"[^aeiouy]{4,}")
# Encoded data that is not a secret: digests, data URIs, SRI hashes, public keys.
DIGEST = re.compile(r"(?i)(?:sha(?:1|224|256|384|512)|md5)[-:=]")
GO_SUM = re.compile(
    r"^[\w.-]+/[\w./~-]+[ \t]+v\d+\.\d+\.\d+(?:[-+][\w.+-]+)?(?:/go\.mod)?[ \t]+"
    r"h1:([A-Za-z0-9+/]{43}=)[ \t]*\r?$",
    re.MULTILINE,
)
NOT_SECRET_BEFORE = re.compile(
    r"(?:base64,|(?:sha(?:1|224|256|384|512)|md5)[-:=]|ssh-(?:rsa|ed25519|dss) |ecdsa-sha2-nistp\d+ )$"
)
PUBLIC_PEM = re.compile(
    r"-----BEGIN (CERTIFICATE|PUBLIC KEY)-----\r?\n"
    r"((?:[A-Za-z0-9+/]+={0,2}\r?\n)+)"
    r"-----END \1-----"
)
NEAR_SECRET = re.compile(
    rf"(?:{KEYWORD}|api[ _-]?key|access[ _-]?key|private[ _-]?key)s?(?:\W{{1,4}}(?:is|was|of|for)\b)?\W{{0,8}}$"
)
_KEY_BEFORE_NAME = re.compile(r"([A-Za-z_][\w.-]{0,63})$")
TOKEN_CELL = re.compile(
    r"[A-Za-z0-9+/_-]{1,200}={0,2}(?:\.[A-Za-z0-9+/_-]{1,200}={0,2}){0,4}"
)
MAX_LEN = 200  # longer unlabeled tokens are encoded blobs, not credentials
MIN_RANDOMNESS, MAX_WORDINESS, MIN_MIXING = 0.87, 0.48, 0.45

_CLASS_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-=",
    "u" * 26 + "l" * 26 + "d" * 10 + "s" * 5,
)
_CLOG2 = tuple(0.0 if i < 2 else i * math.log2(i) for i in range(256))
_LOG2 = tuple(0.0 if i < 1 else math.log2(i) for i in range(256))


def _build_expected_shannon(
    max_n: int = MAX_LEN,
) -> tuple[tuple[float, ...], tuple[float, ...]]:
    """Analytical expected Shannon entropy E[H(n, A)] of n uniform draws from alphabet size A."""
    tables = []
    for alphabet in (62, 64):
        p = 1.0 / alphabet
        q = 1.0 - p
        lp, lq = math.log(p), math.log(q)
        tbl = [1.0] * (max_n + 1)
        for n in range(2, max_n + 1):
            lgn = math.lgamma(n + 1)
            s = 0.0
            for k in range(2, n + 1):
                prob = math.exp(
                    lgn
                    - math.lgamma(k + 1)
                    - math.lgamma(n - k + 1)
                    + k * lp
                    + (n - k) * lq
                )
                s += prob * k * math.log2(k)
            tbl[n] = math.log2(n) - (alphabet / n) * s
        tables.append(tuple(tbl))
    return tables[0], tables[1]


def _build_bigram_scores() -> dict[str, float]:
    """Log-likelihood ratio log2(P_code(ab) / P_uniform(ab)) estimated from code_words.txt."""
    words = files("inconnu").joinpath("data", "code_words.txt").read_text().split()
    counts: Counter[str] = Counter()
    total = 0
    for w in words:
        if w.isascii() and w.isalpha():
            for a, b in zip(w, w[1:]):
                counts[a + b] += 1
                total += 1
    alpha = 0.5
    denom = total + alpha * 676
    return {
        chr(97 + i) + chr(97 + j): math.log2(
            ((counts[chr(97 + i) + chr(97 + j)] + alpha) / denom) * 676.0
        )
        for i in range(26)
        for j in range(26)
    }


_EH62, _EH64 = _build_expected_shannon()
_BIGRAMS = _build_bigram_scores()


def _key_before(text: str, start: int) -> str | None:
    """Extract the key name immediately preceding text[start] in O(key_len)."""
    i = start - 1
    if i < 0:
        return None
    if text[i] in "\"'`":
        i -= 1
    while i >= 0 and text[i].isspace():
        i -= 1
    if i < 0:
        return None
    ch = text[i]
    if ch == ">":
        if i == 0 or text[i - 1] != "=":
            return None
        i -= 2
    elif ch == "=":
        i -= 1
        if i >= 0 and text[i] == ":":
            i -= 1
    elif ch == ":":
        i -= 1
    else:
        return None
    while i >= 0 and text[i].isspace():
        i -= 1
    if i >= 0 and text[i] in "\"'":
        i -= 1
    if i < 0:
        return None
    m = _KEY_BEFORE_NAME.search(text, max(0, i - 63), i + 1)
    return m.group(1) if m is not None else None


def shannon(value: str) -> float:
    n = len(value)
    if n <= 1:
        return 0.0
    s = 0.0
    vcount = value.count
    for ch in set(value):
        c = vcount(ch)
        if c > 1:
            s += _CLOG2[c] if c < 256 else c * math.log2(c)
    return (_LOG2[n] if n < 256 else math.log2(n)) - s / n


def _wordiness(token: str, limit: float = 1.0) -> float:
    """Share of characters in English/code-plausible lowercase/TitleCase runs."""
    runs = LETTER_RUN.findall(token)
    if not runs:
        return 0.0
    n = len(token)
    max_words = sum(len(run) for run in runs if len(run) >= 3)
    if max_words / n <= limit:
        return max_words / n
    bigrams = _BIGRAMS
    words = 0
    for run in runs:
        rl = len(run)
        if rl < 3:
            continue
        low = run.lower()
        vc = (
            low.count("a")
            + low.count("e")
            + low.count("i")
            + low.count("o")
            + low.count("u")
            + low.count("y")
        )
        if vc * 5 < rl or CONSONANTS.search(low) is not None:
            continue
        total_ll = 0.0
        for idx in range(rl - 1):
            total_ll += bigrams[low[idx : idx + 2]]
        if total_ll >= 0.4 * (rl - 1):
            words += rl
    return words / n


def _random_segment(
    token: str, text: str, norm_h: float, wordiness: float, mixing: float
) -> bool:
    """Relax the wordiness gate only for short segments in token-shaped cells."""
    return (
        22 <= len(token) <= 54
        and norm_h >= 0.92
        and wordiness <= 0.45
        and mixing >= 0.30
        and len(text) <= 1024
        and TOKEN_CELL.fullmatch(text.strip()) is not None
    )


def _encoded_text(token: str) -> bool:
    """Base64 of a sentence (test fixtures, encoded messages) rather than of random bytes."""
    if "-" in token or "_" in token:
        return False  # base64url chars are rejected by strict standard base64 decode
    n = len(token)
    lead = _B64_ASCII_LEAD
    # Every 3-byte ASCII block has top bit 0, so token[0::4] must lie in A-Za-f.
    if (
        token[0] not in lead
        or (n > 4 and token[4] not in lead)
        or (n > 8 and token[8] not in lead)
    ):
        return False
    if n > 24:
        try:
            base64.b64decode(token[:24], validate=True).decode("ascii")
        except (binascii.Error, ValueError):
            return False
    try:
        padded = token if n % 4 == 0 else token + "=" * (-n % 4)
        text = base64.b64decode(padded, validate=True).decode("ascii")
    except (binascii.Error, ValueError):
        return False
    return " " in text and sum(c.isalpha() or c in " .,'" for c in text) >= 0.9 * len(
        text
    )


def _json_envelope(token: str) -> bool | None:
    """Return whether encoded object/array content is private, or None for other tokens."""
    n = len(token)
    if n < 3 or n % 4 == 1 or token[:2] not in _JSON_PREFIX2:
        return None
    try:
        prefix = base64.b64decode(
            token[:24] + "=" * (-n % 4 if n < 24 else 0),
            altchars=b"-_",
            validate=True,
        )
        prefix = prefix.lstrip(b" \t\r\n")
        if not prefix and n > MAX_JSON_LEN:
            # Leading whitespace hid the first byte: look further, within the size cap.
            prefix = base64.b64decode(
                token[:MAX_JSON_LEN], altchars=b"-_", validate=True
            ).lstrip(b" \t\r\n")
        if prefix and not prefix.startswith((b"{", b"[")):
            return None
        if n > MAX_JSON_LEN:
            return True
        raw = base64.b64decode(token + "=" * (-n % 4), altchars=b"-_", validate=True)
        if raw in PUBLIC_JSON:
            canonical = base64.b64encode(raw).decode()
            return token not in (canonical, canonical.rstrip("="))
        if isinstance(
            json.loads(raw.decode("utf-8"), parse_int=str, parse_float=str),
            (dict, list),
        ):
            return True
    except RecursionError:
        return True
    except (ValueError, binascii.Error):
        pass
    return None


def _search_before(
    pattern: re.Pattern[str],
    text: str,
    lower: str | None,
    same_len: bool,
    start: int,
    window: int,
) -> bool:
    lo = max(0, start - window)
    if same_len and lower is not None:
        return pattern.search(lower, lo, start) is not None
    return pattern.search(text[lo:start].lower()) is not None


def confidence(
    token: str,
    text: str,
    start: int,
    key: str | None,
    key_info: KeyInfo | None = None,
    lower: str | None = None,
) -> float:
    ki = classify_key(key) if key_info is None else key_info
    same_len = lower is not None and len(lower) == len(text)
    if start == 0 and not ki.is_secret:
        if ki.is_id:
            return 0.0
        if (
            ki.object_prefix is not None
            and token.startswith(ki.object_prefix)
            and _OBJ_SUFFIX.fullmatch(token, len(ki.object_prefix))
        ):
            return 0.0
    if start > 0:
        prev = text[start - 1]
        if prev in ",-:= " and (
            prev != " " or (start >= 5 and text[start - 2] in "aAsS0123456789")
        ):
            if _search_before(NOT_SECRET_BEFORE, text, lower, same_len, start, 24):
                return 0.0

    near_checked = ki.is_secret
    near = ki.is_secret

    def _is_near() -> bool:
        nonlocal near_checked, near
        if not near_checked:
            near_checked = True
            near = start > 0 and _search_before(
                NEAR_SECRET, text, lower, same_len, start, 48
            )
        return near

    if len(token) > MAX_LEN and not _is_near():
        return 0.0

    core = token.rstrip("=")
    n = len(core)
    if n < 2:
        return 0.0
    if (
        n == 36
        and core[8] == "-"
        and core[13] == "-"
        and core[18] == "-"
        and core[23] == "-"
        and UUID.fullmatch(core) is not None
    ):
        return 0.0

    core_monocase = core.islower() or core.isupper()
    if core_monocase:
        if _HAS_DIGIT.search(core) is None:
            return 0.0
        if HEX.fullmatch(core) is not None:
            if not _is_near():
                return 0.0
            return 0.85 if shannon(core) / _LOG2[n if n < 16 else 16] >= 0.8 else 0.0

    k = core.translate(_CLASS_TABLE)
    has_u = "u" in k
    has_l = "l" in k
    if not (has_u or has_l):
        return 0.0
    has_s = "s" in k
    if not has_s and not core_monocase and HEX.fullmatch(core) is not None:
        if not _is_near():
            return 0.0
        return 0.85 if shannon(core) / _LOG2[n if n < 16 else 16] >= 0.8 else 0.0

    sw = (
        k.count("ul")
        + k.count("lu")
        + k.count("ud")
        + k.count("du")
        + k.count("ld")
        + k.count("dl")
    )
    mixing = sw / (n - 1)
    padded_b64 = len(token) != n and len(token) % 4 == 0 and n >= 20
    if mixing < (0.25 if padded_b64 else 0.30):
        return 0.0
    has_uu = "uu" in k
    if not padded_b64 and mixing < MIN_MIXING and not has_uu and not (22 <= n <= 54):
        return 0.0
    if ("-" in core and UUID.search(core) is not None) or (
        ("-" in token or ":" in token or "=" in token)
        and DIGEST.match(token) is not None
    ):
        return 0.0

    if (
        core_monocase
        and _POD_COLUMNS.match(text, start + n)
        and POD_NAME.fullmatch(token)
        and not _is_near()
    ):
        i = start
        while i and text[i - 1] in " \t":
            i -= 1
        if not i or text[i - 1] == "\n":
            return 0.0

    named_key = _key_before(text, start) if start > 0 else None
    object_key = False
    if ki.object_prefix is not None:
        object_key = True
        prefix = ki.object_prefix
        if (
            token.startswith(prefix)
            and _OBJ_SUFFIX.fullmatch(token, len(prefix))
            and not _is_near()
        ):
            return 0.0
    if named_key is not None:
        normalized = CAMEL.sub("_", named_key).lower().rsplit(".", 1)[-1]
        prefix = OBJECT_PREFIXES.get(normalized)
        if prefix is not None:
            object_key = True
            if (
                token.startswith(prefix)
                and _OBJ_SUFFIX.fullmatch(token, len(prefix))
                and not _is_near()
            ):
                return 0.0
    if (
        ki.is_id
        or (
            named_key is not None
            and ID_KEY.search(CAMEL.sub("_", named_key)) is not None
        )
    ) and not _is_near():
        return 0.0

    h = shannon(core)
    is_b64 = has_s and _HAS_SYM.search(core) is not None
    denom = (
        (_EH64[n] if n <= MAX_LEN else 6.0)
        if is_b64
        else (_EH62[n] if n <= MAX_LEN else math.log2(62))
    )
    randomness = h / denom
    if randomness < MIN_RANDOMNESS:
        return 0.0

    has_d = "d" in k
    if not has_d:
        w_limit = 0.25 if (mixing >= 0.45 or (mixing >= 0.30 and has_uu)) else 0.0
    elif mixing >= MIN_MIXING:
        w_limit = MAX_WORDINESS
    elif mixing >= 0.30 and has_uu:
        w_limit = 0.38
    elif padded_b64 and has_u and has_l and randomness >= 0.92:
        w_limit = 0.30
    else:
        w_limit = 0.0

    wordiness = _wordiness(core, limit=w_limit)
    if not (w_limit > 0.0 and wordiness <= w_limit):
        if (
            not (named_key is not None or object_key or _is_near())
            and _random_segment(core, text, randomness, wordiness, mixing)
            and not _encoded_text(token)
        ):
            return 0.6  # the relaxed path: lower confidence, still redacted
        return 0.0

    if _encoded_text(token):
        return 0.0
    score = 0.6 + 0.3 * min((randomness - MIN_RANDOMNESS) / 0.1, 1.0)
    return min(score + (0.25 if _is_near() else 0.0), 0.95)


def _merge_high_covered(
    covered: list[tuple[int, int, float]] | None,
) -> list[tuple[int, int]]:
    """Merge spans with confidence >= 0.95 into sorted disjoint intervals for O(N) sweep."""
    if not covered:
        return []
    high = [(s, e) for s, e, c in covered if c >= 0.95]
    if len(high) <= 1:
        return high
    high.sort()
    merged = [high[0]]
    for s, e in high[1:]:
        if s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return merged


def _public_tokens(text: str) -> set[int]:
    starts = {m.start(1) for m in GO_SUM.finditer(text)}
    for block in PUBLIC_PEM.finditer(text):
        starts.update(m.start() for m in _LONG_TOKEN.finditer(text, *block.span(2)))
    return starts


def _collect(
    text: str,
    lower: str,
    is_ascii: bool,
    has_upper: bool,
    key: str | None,
    key_info: KeyInfo,
    out: list[tuple],
    covered: list[tuple[int, int, float]] | None = None,
    is_alnum: bool | None = None,
) -> None:
    """Append entropy candidates to out, skipping spans already dominated at >= 0.95 confidence."""
    n_text = len(text)
    if covered:
        merged_cov = _merge_high_covered(covered)
        cov_n = len(merged_cov)
        if cov_n == 1 and merged_cov[0][0] == 0 and merged_cov[0][1] == n_text:
            return
    else:
        merged_cov = ()
        cov_n = 0

    if is_alnum is None:
        is_alnum = text.isalnum()
    if n_text >= 20 and is_ascii and is_alnum and not key_info.is_secret:
        if key_info.is_id and text[:2] not in _JSON_PREFIX2:
            return

    same_len = len(lower) == n_text
    full_token_span = False
    if n_text >= 20 and (
        has_upper
        or key_info.is_secret
        or "ey" in text
        or "ew" in text
        or _HAS_DIGIT.search(text) is not None
    ):
        cov_i = 0
        public_tokens = (
            _public_tokens(text)
            if not key_info.is_secret and ("h1:" in text or "-----BEGIN " in text)
            else ()
        )
        for m in _LONG_TOKEN.finditer(text):
            start, end = m.span()
            if start == 0 and end == n_text:
                full_token_span = True
            if start > 0 and not is_ascii and text[start - 1].isalnum():
                continue
            if end < n_text:
                nxt = text[end]
                if nxt == "=" or nxt in "+/-_" or nxt.isalnum():
                    continue
            if cov_n:
                while cov_i < cov_n and merged_cov[cov_i][1] <= start:
                    cov_i += 1
                if (
                    cov_i < cov_n
                    and merged_cov[cov_i][0] <= start
                    and end <= merged_cov[cov_i][1]
                ):
                    continue
            token = m.group()
            if token[:2] in _JSON_PREFIX2:
                private = _json_envelope(token)
                if private:
                    out.append((start, end, "SECRET:entropy", 0.95, "entropy"))
                    continue
                if (
                    private is False
                    and not key_info.is_secret
                    and not (
                        start > 0
                        and _search_before(
                            NEAR_SECRET, text, lower, same_len, start, 48
                        )
                    )
                ):
                    continue
            if start in public_tokens:
                continue
            conf = confidence(token, text, start, key, key_info, lower)
            if conf:
                out.append((start, end, "SECRET:entropy", conf, "entropy"))

    if (
        not full_token_span
        and n_text >= 3
        and (
            "ey" in text
            or "ew" in text
            or "e3" in text
            or (
                has_upper and ("W" in text or "I" in text or "C" in text or "D" in text)
            )
        )
    ):
        if is_alnum:
            if (
                text[:2] in _JSON_PREFIX2
                and not (cov_n and merged_cov[0][0] == 0 and merged_cov[0][1] == n_text)
                and _json_envelope(text)
            ):
                out.append((0, n_text, "SECRET:entropy", 0.95, "entropy"))
        elif _SHORT_B64_HINT.search(text) is not None:
            cov_i = 0
            for m in _SHORT_B64_JSON.finditer(text):
                start, end = m.span()
                if cov_n:
                    while cov_i < cov_n and merged_cov[cov_i][1] <= start:
                        cov_i += 1
                    if (
                        cov_i < cov_n
                        and merged_cov[cov_i][0] <= start
                        and end <= merged_cov[cov_i][1]
                    ):
                        continue
                if _json_envelope(m.group()):
                    out.append((start, end, "SECRET:entropy", 0.95, "entropy"))


def find(text: str, key: str | None):
    """Yield (start, end, type, confidence, detector) candidates."""
    out: list[tuple] = []
    lower = text.lower()
    _collect(text, lower, text.isascii(), lower != text, key, classify_key(key), out)
    yield from out
