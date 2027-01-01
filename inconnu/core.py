"""redact(): run every detector, keep the most confident non-overlapping spans, replace them with typed placeholders."""

from __future__ import annotations

from operator import itemgetter

from . import credentials, entropy, markdown, person, pii
from ._keys import NO_KEY, KeyInfo, classify_key, is_secret_key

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
    if DETECTORS is not _DEFAULT_DETECTORS:
        detectors = (
            (*DETECTORS, markdown.find)
            if "|" in text and ("\n" in text or "\r" in text)
            else DETECTORS
        )
        return _merge([c for find in detectors for c in find(text, key) if c[3] >= LOW])

    if key_info is None:
        key_info = NO_KEY if key is None else classify_key(key)
    is_ascii = text.isascii()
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
    if len(out) == 1 and out[0][0] == 0 and out[0][1] == n and out[0][3] >= 0.95:
        return out
    cred_n = len(out)
    is_alnum = text.isalnum()
    _pii_collect(text, lower, has_upper, key, key_info, out, url_pw, is_ascii, is_alnum)
    if cred_n and len(out) > cred_n:
        # Match _DEFAULT_DETECTORS tie-breaking order (pii before credentials).
        out = out[cred_n:] + out[:cred_n]
    if (
        n >= 16
        and text[-6] == "-"
        and not key_info.is_secret
        and entropy.POD_NAME.fullmatch(text)
    ):
        return _merge(out)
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
    # Per-call dedup keyed by column -> text; discarded on return.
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

    A secret key in "name" gives context to its sibling string "value".
    A dict with "rows" (lists) and "cols" or "columns" (names or {"name": ...}) gives each row cell its column name.
    Two keys that redact to the same placeholder become "[EMAIL]" and "[EMAIL] (2)". Tuples come back as lists.
    Types JSON lacks (dates, bytes, Decimal, sets, sqlite3.Row) come back unchanged and unredacted: convert them first.
    """
    seen_by_key: dict[str | None, dict[str, str | None]] = {}
    key_infos: dict[str | None, KeyInfo] = {None: NO_KEY}
    miss = _MISS

    def redact_str(txt: str, ctx_key: str | None) -> str | None:
        bucket = seen_by_key.get(ctx_key)
        if bucket is None:
            bucket = {}
            seen_by_key[ctx_key] = bucket
            ki = NO_KEY if ctx_key is None else classify_key(ctx_key)
            key_infos[ctx_key] = ki
        else:
            cached = bucket.get(txt, miss)
            if cached is not miss:
                return cached
            ki = key_infos[ctx_key]
        spans = _spans(txt, ctx_key, ki)
        if spans:
            redacted = _apply(txt, spans)
            bucket[txt] = redacted
            return redacted
        bucket[txt] = None
        return None

    def columns(node: dict) -> list | None:
        cols = node.get("cols")
        if cols is None:
            cols = node.get("columns")
        if isinstance(cols, ARRAY) and isinstance(node.get("rows"), ARRAY):
            return [c.get("name") if isinstance(c, dict) else c for c in cols]
        return None

    def walk(node, key: str | None, parent: str | None = None):
        if isinstance(node, str):
            res = redact_str(node, key)
            return node if res is None else res
        if isinstance(node, dict):
            names = columns(node)
            out = {}
            next_suffix: dict[object, int] = {}
            for k, v in node.items():
                if k == "rows" and names:
                    col_keys = [
                        (
                            name if isinstance(name, str) else key,
                            name
                            if isinstance(name, str) and "." not in name
                            else parent,
                        )
                        for name in names
                    ]
                    n_cols = len(col_keys)
                    value = []
                    for row in v:
                        if isinstance(row, ARRAY):
                            out_row = [
                                walk(cell, ck, cp)
                                for cell, (ck, cp) in zip(row, col_keys)
                            ]
                            if len(row) > n_cols:
                                out_row.extend(
                                    walk(cell, key, parent) for cell in row[n_cols:]
                                )
                            value.append(out_row)
                        else:
                            value.append(walk(row, key, parent))
                else:
                    if (
                        k == "value"
                        and isinstance(v, str)
                        and v not in ("required", "optional")
                        and isinstance(sibling := node.get("name"), str)
                        and is_secret_key(sibling)
                    ):
                        child_key, child_parent = sibling, None
                    elif isinstance(k, str):
                        if "." in k:
                            child_key, child_parent = k, None
                        else:
                            child_key = f"{parent}.{k}" if parent else k
                            child_parent = k
                    else:
                        child_key, child_parent = key, parent
                    value = walk(v, child_key, child_parent)
                if isinstance(k, str):
                    res = redact_str(k, None)
                    name = base = k if res is None else res
                else:
                    name = base = k
                if name in out:
                    n = next_suffix.get(base, 2)
                    while (name := f"{base} ({n})") in out:
                        n += 1
                    next_suffix[base] = n + 1
                out[name] = value
            return out
        if isinstance(node, ARRAY):
            return [walk(v, key, parent) for v in node]
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            # An integral float (4155552671.0 from a database driver) is checked as the integer it holds.
            txt = (
                str(int(node))
                if isinstance(node, float) and node.is_integer()
                else str(node)
            )
            res = redact_str(txt, key)
            return node if res is None else res
        return node

    return walk(data, None)
