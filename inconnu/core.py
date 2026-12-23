"""redact(): run every detector, keep the most confident non-overlapping spans, replace them with typed placeholders."""

from __future__ import annotations

from operator import itemgetter

from . import credentials, entropy, markdown, person, pii
from ._keys import NO_KEY, KeyInfo, classify_key

# Below LOW a candidate is dropped; at or above it, it is redacted. The threshold comes from evals/.
LOW = 0.5
_DEFAULT_DETECTORS = (pii.find, credentials.find, person.find, entropy.find)
DETECTORS = _DEFAULT_DETECTORS
MIN_LENGTH = 5  # shorter unkeyed cells cannot hold any detected type ("Dr Li" is 5)
# json.dumps writes both as arrays; database drivers return rows as tuples.
ARRAY = (list, tuple)
_START = itemgetter(0)


def _merge(candidates: list[tuple]) -> list[tuple]:
    n = len(candidates)
    if n == 0:
        return []
    if n == 1:
        return candidates if candidates[0][3] >= LOW else []
    filtered = [c for c in candidates if c[3] >= LOW]
    if len(filtered) <= 1:
        return filtered
    filtered.sort(key=_START)
    kept: list[tuple] = []
    for c in filtered:
        start, end, _, confidence, _ = c
        if not kept or start >= kept[-1][1]:
            kept.append(c)
            representative = c
            continue
        # Cover the full connected span, with the longest finding as its label.
        representative = max(
            representative, c, key=lambda s: (s[1] - s[0], s[3], -s[0])
        )
        merged = kept[-1]
        kept[-1] = (
            merged[0],
            max(merged[1], end),
            representative[2],
            max(merged[3], confidence),
            representative[4],
        )
    return kept


_cred_collect = credentials._collect
_pii_collect = pii._collect
_person_collect = person._collect
_entropy_collect = entropy._collect
_person_has_ws = person._HAS_WS.search
_uuid_fullmatch = entropy.UUID.fullmatch
_hex_fullmatch = entropy.HEX.fullmatch


def _spans(text: str, key: str | None, key_info: KeyInfo | None = None) -> list[tuple]:
    n = len(text)
    if n < MIN_LENGTH and not key:
        return []
    if DETECTORS is _DEFAULT_DETECTORS:
        if key_info is None:
            key_info = NO_KEY if key is None else classify_key(key)
        is_ascii = text.isascii()
        # Fast exits for pure UUIDs and pure lowercase hex hashes (never hold PII/secrets unless secret-keyed).
        if is_ascii and not key_info.is_secret and not key_info.is_name:
            if (
                n == 36
                and text[8] == "-"
                and text[13] == "-"
                and text[18] == "-"
                and text[23] == "-"
                and _uuid_fullmatch(text) is not None
            ):
                return []
            if (
                n >= 20
                and text.islower()
                and not text.startswith("e3")
                and _hex_fullmatch(text) is not None
            ):
                return []
        out: list[tuple] = []
        lower = text.lower()
        has_upper = lower != text
        url_pw = _cred_collect(text, lower, key, key_info, out)
        # If credentials already matched the entire cell at >= 0.95 confidence (JWE, JWT, PEM, provider key),
        # no other detector can produce a longer or higher-confidence span.
        if len(out) == 1 and out[0][0] == 0 and out[0][1] == n and out[0][3] >= 0.95:
            return out
        cred_n = len(out)
        is_alnum = text.isalnum()
        _pii_collect(
            text, lower, has_upper, key, key_info, out, url_pw, is_ascii, is_alnum
        )
        if cred_n and len(out) > cred_n:
            # Preserve _DEFAULT_DETECTORS tie-breaking order (pii before credentials).
            out = out[cred_n:] + out[:cred_n]
        covered = [(s, e, c) for s, e, _, c, _ in out if c >= 0.95] if out else None
        if (
            key_info.is_name
            or key_info.is_assignee_type
            or (not is_alnum and (" " in text or _person_has_ws(text) is not None))
        ):
            _person_collect(text, lower, is_ascii, key, key_info, out)
        _entropy_collect(
            text, lower, is_ascii, has_upper, key, key_info, out, covered, is_alnum
        )
        if "|" in text and ("\n" in text or "\r" in text):
            out.extend(markdown.find(text, key))
        return _merge(out) if out else []
    detectors = (
        (*DETECTORS, markdown.find)
        if "|" in text and ("\n" in text or "\r" in text)
        else DETECTORS
    )
    candidates = [c for find in detectors for c in find(text, key) if c[3] >= LOW]
    return _merge(candidates)


def _apply(text: str, spans: list[tuple]) -> str:
    if not spans:
        return text
    if len(spans) == 1:
        start, end, kind, _, _ = spans[0]
        return f"{text[:start]}[{kind}]{text[end:]}"
    out, last = [], 0
    for start, end, kind, _, _ in spans:
        out.append(text[last:start])
        out.append(f"[{kind}]")
        last = end
    out.append(text[last:])
    return "".join(out)


def _format_findings(spans: list[tuple]) -> list[dict]:
    return [
        {
            "type": k,
            "start": s,
            "end": e,
            "confidence": round(c, 2),
            "detector": d,
        }
        for s, e, k, c, d in spans
    ]


def redact(text: str, key: str | None = None) -> tuple[str, list[dict]]:
    """Return (redacted_text, findings). key is the column or JSON key the text came from, if any."""
    spans = _spans(text, key)
    if not spans:
        return text, []
    return _apply(text, spans), _format_findings(spans)


_MISS = object()


def redact_batch(
    cells: list[str], keys: list[str | None] | None = None
) -> list[tuple[str, list[dict]]]:
    """Redact many short texts, such as the cells of a query result; keys are their column names.

    Returns one (redacted_text, findings) per cell. Findings carry type, start, end, confidence and
    detector, never the value.
    """
    if keys is not None and len(cells) != len(keys):
        raise ValueError("cells and keys must have the same length")
    # Per-call local deduplication keyed by column -> text so CPython reuses cached str hashes
    # with zero tuple allocations; the cache is discarded as soon as redact_batch returns.
    results: list[tuple[str, list[dict]]] = []
    append = results.append
    miss = _MISS
    if keys is None:
        seen: dict[str, tuple[str, list[tuple]] | None] = {}
        get = seen.get
        for text in cells:
            cached = get(text, miss)
            if cached is None:
                append((text, []))
            elif cached is not miss:
                append((cached[0], _format_findings(cached[1])))
            else:
                spans = _spans(text, None, NO_KEY)
                if spans:
                    redacted = _apply(text, spans)
                    seen[text] = (redacted, spans)
                    append((redacted, _format_findings(spans)))
                else:
                    seen[text] = None
                    append((text, []))
    else:
        seen_by_key: dict[str | None, dict[str, tuple[str, list[tuple]] | None]] = {}
        key_infos: dict[str | None, KeyInfo] = {None: NO_KEY}
        prev_key: object = miss
        bucket: dict[str, tuple[str, list[tuple]] | None] = {}
        cur_ki: KeyInfo = NO_KEY
        get = bucket.get
        for text, key in zip(cells, keys):
            if key != prev_key:
                prev_key = key
                b = seen_by_key.get(key)
                if b is None:
                    b = {}
                    seen_by_key[key] = b
                    cur_ki = NO_KEY if key is None else classify_key(key)
                    key_infos[key] = cur_ki
                else:
                    cur_ki = key_infos[key]
                bucket = b
                get = b.get
            cached = get(text, miss)
            if cached is None:
                append((text, []))
            elif cached is not miss:
                append((cached[0], _format_findings(cached[1])))
            else:
                spans = _spans(text, key, cur_ki)
                if spans:
                    redacted = _apply(text, spans)
                    bucket[text] = (redacted, spans)
                    append((redacted, _format_findings(spans)))
                else:
                    bucket[text] = None
                    append((text, []))
    return results


def redact_json(data):
    """Redact every string, integer and dict key in a JSON value; dict keys and column names give context.

    A dict with "rows" (lists) and "cols" or "columns" (names or {"name": ...}) gives each row cell its column name.
    Two keys that redact to the same placeholder become "[EMAIL]" and "[EMAIL] (2)". Tuples come back as lists.
    Types JSON lacks (dates, bytes, Decimal, sets, sqlite3.Row) come back unchanged and unredacted: convert them first.
    """
    cells: list[str] = []
    keys: list[str | None] = []

    def columns(node: dict) -> list | None:
        cols = node.get("cols", node.get("columns"))
        if isinstance(cols, ARRAY) and isinstance(node.get("rows"), ARRAY):
            return [c.get("name") if isinstance(c, dict) else c for c in cols]
        return None

    def walk(node, key, visit):
        if isinstance(node, dict):
            names = columns(node)
            out = {}
            next_suffix = {}
            for k, v in node.items():
                if k == "rows" and names:
                    value = [
                        [
                            walk(cell, name if isinstance(name, str) else key, visit)
                            for cell, name in zip(row, names)
                        ]
                        + [walk(cell, key, visit) for cell in row[len(names) :]]
                        if isinstance(row, ARRAY)
                        else walk(row, key, visit)
                        for row in v
                    ]
                else:
                    value = walk(v, k if isinstance(k, str) else key, visit)
                name = base = visit(k, None) if isinstance(k, str) else k
                if name in out:
                    n = next_suffix.get(base, 2)
                    while (name := f"{base} ({n})") in out:
                        n += 1
                    next_suffix[base] = n + 1
                out[name] = value
            return out
        if isinstance(node, ARRAY):
            return [walk(v, key, visit) for v in node]
        if isinstance(node, (str, int, float)) and not isinstance(node, bool):
            return visit(node, key)
        return node

    def text(node) -> str:
        # An integral float (4155552671.0 from a database driver) is checked as the integer it holds.
        return (
            str(int(node))
            if isinstance(node, float) and node.is_integer()
            else str(node)
        )

    def collect(node, key):
        cells.append(text(node))
        keys.append(key)
        return node

    walk(data, None, collect)
    results = iter(redact_batch(cells, keys))

    def replace(node, key):
        redacted, findings = next(results)
        return redacted if findings or isinstance(node, str) else node

    return walk(data, None, replace)
