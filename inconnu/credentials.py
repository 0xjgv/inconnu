"""Secret rules: provider token formats, credential blocks, and key=value pairs.

Formats follow the public gitleaks rule set (https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml)
and the providers' own token documentation.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import unquote

from ._keys import (
    CAMEL as CAMEL,
)
from ._keys import (
    KEYWORD as KEYWORD,
)
from ._keys import (
    SECRET_KEY as SECRET_KEY,
)
from ._keys import (
    SESSION_KEY as SESSION_KEY,
)
from ._keys import (
    KeyInfo,
    classify_key,
    is_secret_key,
)

URL_USERINFO_PREFIX = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@?#]{0,64}:")

# (kind, pattern, confidence, literals). The secret is group "s" when present, else the whole match.
# A rule's regex only runs when one of its literals occurs in the text: most cells hold none.
RULES = [
    (
        "aws-access-key",
        r"(?<![^\W_])(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![^\W_])",
        0.97,
        ("AKIA", "ASIA", "ABIA", "ACCA", "A3T"),
    ),
    (
        "github-token",
        r"(?<![^\W_])(?:gh[pousr]_[0-9A-Za-z]{36}(?![0-9A-Za-z])|github_pat_[0-9A-Za-z_]{82}(?![^\W_]))",
        0.99,
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    (
        "gitlab-token",
        r"\bgl(?:pat|dt|ptt|rt|cbt)-[0-9A-Za-z_-]{20,}",
        0.99,
        ("glpat-", "gldt-", "glptt-", "glrt-", "glcbt-"),
    ),
    (
        "anthropic-key",
        r"\bsk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_-]{32,}",
        0.99,
        ("sk-ant-",),
    ),
    (
        "openai-key",
        r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|[A-Za-z0-9]{48})\b",
        0.97,
        ("sk-",),
    ),
    (
        "digitalocean-token",
        r"(?<![^\W_])do[opr]_v1_[0-9a-f]{64}(?![0-9A-Za-z])",
        0.99,
        ("_v1_",),
    ),
    (
        "vault-token",
        # A digit or capital tells a token from code such as hvs.get_secret_from_store.
        r"(?<![A-Za-z0-9])hv[bsr]\.(?=[a-z_-]*[A-Z0-9])[A-Za-z0-9_-]{20,}",
        0.97,
        ("hvs.", "hvb.", "hvr."),
    ),
    (
        "telegram-bot-token",
        r"(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])",
        0.97,
        (":aa",),
    ),
    ("slack-token", r"\bxox[abposr]-(?:\d+-)+[0-9A-Za-z-]{10,}", 0.97, ("xox",)),
    (
        "slack-webhook",
        r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_-]{20,}",
        0.99,
        ("hooks.slack.com",),
    ),
    (
        "discord-webhook",
        r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}",
        0.99,
        ("discord",),
    ),
    (
        "stripe-key",
        r"\b(?:(?:[sr]k_live_|whsec_)[A-Za-z0-9_-]+|[sr]k_test_[A-Za-z0-9]{20,}\b)",
        0.99,
        ("_live_", "_test_", "whsec_"),
    ),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}(?![\w-])", 0.95, ("AIza",)),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b", 0.97, ("npm_",)),
    ("pypi-token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}", 0.99, ("pypi-",)),
    ("sendgrid-key", r"\bSG\.[\w-]{22}\.[\w-]{43}(?![\w-])", 0.99, ("SG.",)),
    (
        "jwt",
        # A JSON object header starts with '{' or JSON whitespace in base64url. Starting only
        # at those exact 2-char prefixes keeps the scan linear with unbounded segments.
        r"(?<![\w-])(?:e[wy3]|I[ACFH]|C[QSVXgiln]|D[QSVX])[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*(?![\w-])",
        0.95,
        (
            "ey",
            "ew",
            "e3",
            "ia",
            "ic",
            "if",
            "ih",
            "cq",
            "cs",
            "cv",
            "cx",
            "cg",
            "ci",
            "cl",
            "cn",
            "dq",
            "ds",
            "dv",
            "dx",
        ),
    ),
    (
        "password-hash",
        r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$[^\s\"']{20,}|\b(?:pbkdf2_sha(?:1|256)|bcrypt_sha256|scrypt)\$[^\s\"']{20,}",
        0.95,
        ("$2", "$argon2", "pbkdf2_", "bcrypt_", "scrypt$"),
    ),
    (
        "url-password",
        rf"{URL_USERINFO_PREFIX.pattern}(?P<s>[^\s\"'<>]+)@(?:[\w.-]+|\[[0-9A-Fa-f:.]+\])",
        0.97,
        ("://",),
    ),
    ("bearer", r"(?i:\bbearer)\s+(?P<s>[A-Za-z0-9._~+/-]{16,}=*)", 0.9, ("earer",)),
    (
        "basic-auth",
        r"(?i:\bbasic)\s+(?P<s>[A-Za-z0-9+/]{12,}={0,2})(?![\w+/=])",
        0.85,
        ("Basic",),
    ),
]
RULES = [
    (kind, re.compile(pattern), conf, tuple(lit.lower() for lit in literals))
    for kind, pattern, conf, literals in RULES
]
_JWT_RULE = next(pattern for kind, pattern, *_ in RULES if kind == "jwt")
_URL_PW_RULE = next(pattern for kind, pattern, *_ in RULES if kind == "url-password")
URL_PASSWORD = _URL_PW_RULE
_OTHER_RULES = tuple(
    (kind, pattern, conf, "s" if "s" in pattern.groupindex else 0, literals)
    for kind, pattern, conf, literals in RULES
    if kind not in ("jwt", "url-password")
)

# Compact JWE: protected header, encrypted key (empty for direct encryption), IV, ciphertext, tag.
_JWE_HEADER_START = r"(?:e[wy3]|I[ACFH]|C[QSVXgiln]|D[QSVX])"
_JWT_EW_RULE = re.compile(
    r"(?<![\w-])e[wy][A-Za-z0-9_-]+\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*(?![\w-])"
)
_JSON_OBJ_B64_DOT = re.compile(
    rf"(?<![A-Za-z0-9_-]){_JWE_HEADER_START}[A-Za-z0-9_-]{{8,}}\."
)
JWE = re.compile(
    rf"(?<![\w.-])(?P<header>{_JWE_HEADER_START}[A-Za-z0-9_-]{{0,4094}})\.[A-Za-z0-9_-]*\."
    r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+(?![\w=-]|\.[\w.-])"
)
# One shell word: quoted strings, $(...), escapes and plain characters, in any mix. A quote that never closes is plain.
# "&" separates commands only next to a space or another "&", so unquoted URLs with a query stay one word.
# A ")" outside quotes ends the word: it closes the $(...) around the command.
_SHELL_WORD = re.compile(
    r"""(?:"(?:[^"\\]|\\.)*"|'[^']*'|\$\((?:[^()\r\n]|\([^()\r\n]*\))*\)|\\[^\r\n]|\\\r?\n(?=\S)"""
    r"""|&(?![&\s])|[^\s\\\x60|;&<>)])+""",
    re.DOTALL,
)
_SHELL_GAP = re.compile(r"(?:[ \t<>]|\\\r?\n)*")  # "<" and ">" only redirect
_CURL = re.compile(r"\bcurl(?:\.exe)?(?=[ \t]|\\\r?\n)")
# Short flags that take no argument can share the dash with -u, as in -su.
_CURL_USER_OPTION = re.compile(
    r"-[#0-9aBfgGiIjJklLMnNOpqRsSvZ]*[uU]|--(?:proxy-)?user(?:=|$)"
)
PEM_BEGIN = re.compile(r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----")
PEM_END = re.compile(r"-----END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----")
# Backticks and trailing ,;)}] belong to the surrounding prose or code, as for bare key=value values.
URL = re.compile(
    r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://(?:[^\s\"'<>\x60,;)}\]]|[,;)}\]](?=[^\s\"'<>\x60,;)}\]]))+"
)
QUERY_VALUE = re.compile(r"(?:^|&)(?P<key>[^&=#]+)=(?P<s>[^&#]*)")
COOKIE_HEADER = re.compile(
    r"(?im)(?<![\w-])(?P<set>set-)?cookie[ \t]*:[ \t]*(?P<s>[^\r\n]*)"
)
COOKIE_PAIR = re.compile(
    r'(?m)(?:^|;)[^\S\n]*(?P<key>[^\s=;]+)[^\S\r\n]*=[^\S\r\n]*(?:"(?P<dq>(?:\\[^\r\n]|[^"\\\r\n])*)"(?=\s*(?:;|$))'
    r'|"(?P<unclosed>[^\r\n]*)|(?P<bare>[^;\r\n]*))'
)
COOKIE_PREFERENCES = frozenset({"theme", "locale", "language", "color_scheme"})
COOKIE_ATTRIBUTES = frozenset(
    {"path", "domain", "expires", "max-age", "samesite", "priority"}
)
URL_PORT = re.compile(r"(?P<port>\d+)[/#?]")
_URL_TOKEN = re.compile(r"[^\s\"'<>]+")
_URL_SCHEME = re.compile(r"\b(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{1,20})://")
_URL_HOST = re.compile(
    r"(?P<host>\w(?:[\w.-]*\w)?|\[[0-9A-Fa-f:.]+\])"
    r"(?P<port>:\d{1,5})?(?:[/?#|]|\\(?:[\"'nrt\\]|$)|[.,;)}\]\x60]*$)"
)

_PROV_CS = re.compile(
    r"\$(?:2|argon2)|_(?:live_|test_)|:AA|do[opr]_v1_|hv[bsr]\.|A(?:3T|BIA|CCA|Iza|KIA|SIA)|bcrypt_"
    r"|g(?:h[oprus]_|ithub_pat_|l(?:cbt-|dt-|p(?:at-|tt-)|rt-))"
    r"|npm_|p(?:bkdf2_|ypi-)|s(?:crypt\$|k-)|SG\.|whsec_|xox"
)
_KW_PREFILTER = re.compile(
    r"c(?:ookie|redential)|key|p(?:ass|wd)|s(?:e(?:cret|ssion)|ignature)|token"
)
_URL_WEBHOOK_RULES = tuple(
    item for item in _OTHER_RULES if item[0] in ("slack-webhook", "discord-webhook")
)
_AUTH_HEADER_RULES = tuple(
    item for item in _OTHER_RULES if item[0] in ("bearer", "basic-auth")
)
_TOKEN_RULES = tuple(
    item
    for item in _OTHER_RULES
    if item[0] not in ("slack-webhook", "discord-webhook", "bearer", "basic-auth")
)

_EMBEDDED_STRIPE = re.compile(r"(?<=_)[sr]k_live_[A-Za-z0-9_-]{20,}")
_STRIPE_SEGMENT = re.compile(r"[A-Za-z0-9]{10,}")
_LITERAL_PART = r"""(?:"[A-Za-z0-9_-]{1,128}"|'[A-Za-z0-9_-]{1,128}')"""
_LITERAL = re.compile(_LITERAL_PART)
_OVERLAPPING_LITERAL_WINDOWS = re.compile(
    rf"""(?<![\w\\'"])(?=(?P<window>{_LITERAL_PART}(?:[ \t]{{0,8}}\+[ \t]{{0,8}}{_LITERAL_PART}){{1,5}}))"""
)
_CONCAT_PROVIDER_RULES = tuple(
    item
    for item in _TOKEN_RULES
    if item[0]
    in {"aws-access-key", "github-token", "stripe-key", "google-api-key", "npm-token"}
)


# Keyword-first anchor on lowercased text; CI fallback handles length-expanding Unicode such as 'İ'.
_KW_ASSIGN = re.compile(
    rf"(?P<kw>{KEYWORD})(?![a-z0-9_-])[\"']?\s*(?::=|=>|=|:(?=[\s\"'\x60]))"
)
_KW_ASSIGN_CI = re.compile(
    rf"(?P<kw>{KEYWORD})(?![A-Za-z0-9_-])[\"']?\s*(?::=|=>|=|:(?=[\s\"'\x60]))",
    re.IGNORECASE,
)
_KV_PREFIX = re.compile(
    r"(?:^|(?<![A-Za-z0-9]))(?:[\w.-]{0,48}?(?:[_.-]|(?<=[a-z0-9])))?$"
)
_KV_VALUE = re.compile(
    r"\s*(?:\"(?P<dq>(?:[^\"\\\n]|\\.?)*)(?:\"|(?=\n|\Z))"
    r"|'(?P<sq>(?:[^'\\\n]|\\.?)*)(?:'|(?=\n|\Z))"
    r"|\x60(?P<bq>[^\x60\n]*)(?:\x60|(?=\n|\Z))"
    # An unquoted {{ template }} can contain spaces and quotes.
    r"|(?P<bare>\{\{[^{}\r\n]*\}\}(?=[,;)}\]]*(?:[\s\"'\x60<>]|\Z))"
    r"|(?:[^\s\"'\x60,;)}\]<>]|[,;)}\]](?=[^\s\"'\x60,;)}\]]))+))"
)
# An unquoted labeled passphrase on its own line can contain spaces.
PASSPHRASE_LINE = re.compile(
    r"(?im)^[ \t]*(?:[-*+][ \t]+)?passphrase[ \t]*:[ \t]*"
    r"""([^"'\x60 \t\r\n][^\r\n]*)"""
)
# [REDACTED] and the placeholders this redactor emits, so its own output stays as it is.
BRACKET_PLACEHOLDER = re.compile(
    r"(?i)\[(?:SECRET:[a-z-]+|REDACTED|EMAIL|PHONE|IP|SSN|CARD|IBAN|PERSON)\]"
)
PLACEHOLDER = re.compile(
    r"^(?:(?i:none|null|nil|undefined|true|false|str|string|int|bool|bytes|any|optional\[.*|secret|password|token|"
    r"changeme|redacted|hidden|example|test|xxx+)|\*+|\.{3}|<[^>]*>|\$\{[^}]*\}?|\{\{.*\}\}|%\(?\w*\)?s|"
    r"\$[A-Z][A-Z0-9_]*|\$[a-z][a-z_]*|)$"
)
_CODE_CALL_ATOM = (
    r"""(?:[A-Za-z_][A-Za-z0-9_]*|-?\d+|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*')"""
)
_CODE_CALL_ARGS = rf"\([ \t]*(?:{_CODE_CALL_ATOM}(?:[ \t]*[,./=:+-][ \t]*{_CODE_CALL_ATOM})*)?[ \t]*\)"
_CODE_SUBSCRIPT = r"""\[[ \t]*(?:[A-Za-z_][A-Za-z0-9_.]*|-?\d+|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*')[ \t]*\]"""
CODE_CALL = re.compile(
    rf"(?:(?:[a-z_][a-z0-9_]*|[A-Za-z_][A-Za-z_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
    rf"(?:{_CODE_CALL_ARGS}|{_CODE_SUBSCRIPT})"
    rf"(?:\.[A-Za-z_][A-Za-z0-9_]*{_CODE_CALL_ARGS})*"
    rf"|\$\([A-Za-z_][\w.-]*(?:[ \t]+[^)\r\n]*)?\))"
    r"(?=$|[\s\"'\x60,;)}\]<>])"
)
_TF_INDEX = r"(?:\[(?:\d+|\*|each\.(?:key|value)|count\.index)\])?"
CODE_VALUE = re.compile(
    r":$|^(?:os|process|self|this|config|settings|env|request|req|ctx|params|args|kwargs|cls)\."
    # Terraform: var.db_password, module.db[0].password, aws_secretsmanager_secret_version.db.secret_string
    rf"|^(?:var|local|module\.[A-Za-z_][\w-]*{_TF_INDEX}"
    r"|(?:data\.[a-z0-9]+|aws|azurerm|google|kubernetes|random|tls|vault)_[a-z0-9_]+"
    rf"\.[A-Za-z_][\w-]*{_TF_INDEX})(?:\.[A-Za-z_][\w-]*{_TF_INDEX})+$"
)
_ALPHA_UNDER = re.compile(r"[A-Za-z_]+")


def secret_key(key: str | None) -> bool:
    return is_secret_key(key)


def value_confidence(value: str, quoted: bool, code_assignment: bool = False) -> float:
    """How likely the value of a secret-named key is a real secret rather than code or a placeholder."""
    value = value.strip()
    if PLACEHOLDER.match(value) or BRACKET_PLACEHOLDER.fullmatch(value):
        return 0.0
    if quoted:
        if len(value) < 4:
            return 0.5  # a short literal under a secret name (a PIN, "abc"): uncertain
        return 0.9 if len(value) >= 8 or not value.isalpha() else 0.7
    if CODE_CALL.fullmatch(value) or (code_assignment and CODE_VALUE.search(value)):
        return 0.0
    if value.isdigit():
        return 0.6 if len(value) >= 6 else 0.9
    if _ALPHA_UNDER.fullmatch(value):
        if secret_key(value):
            return 0.0  # passwd = passwd + ...: the variable itself, not a literal
        return 0.5  # a bare word (PASSWORD=hunter, id-token: write, password=access): uncertain, still redacted
    return 0.9 if len(value) >= 4 else 0.5


def _jwe_spans(text: str):
    """Recognize compact JWE by its protected header without decrypting or verifying the value."""
    if text.count(".") < 4 or _JSON_OBJ_B64_DOT.search(text) is None:
        return
    for m in JWE.finditer(text):
        encoded = m["header"]
        try:
            raw = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
            )
            if not raw.lstrip().startswith(b"{"):
                continue
            header = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            continue
        if isinstance(header, dict) and all(
            isinstance(header.get(k), str) and header[k] for k in ("alg", "enc")
        ):
            yield m.span()


def _select_url_host(
    text: str, pw_start: int, slice_end: int
) -> tuple[int, re.Match[str]] | None:
    dotted: tuple[int, re.Match[str]] | None = None
    fallback: tuple[int, re.Match[str]] | None = None
    pos = pw_start
    while (at := text.find("@", pos, slice_end)) != -1:
        host_m = _URL_HOST.match(text, at + 1, slice_end)
        if host_m is not None:
            host = host_m.group("host")
            if host_m.group("port") is not None or host[0] == "[":
                if dotted is None or (
                    text.find("?", dotted[1].end(), at) == -1
                    and text.find("#", dotted[1].end(), at) == -1
                ):
                    return at, host_m
            elif "." in host:
                if dotted is None:
                    dotted = (at, host_m)
            else:
                fallback = (at, host_m)
        pos = at + 1
    return dotted or fallback


def _is_port_prefix(
    text: str,
    scheme: str,
    authority_start: int,
    pw_start: int,
    at: int,
    slice_end: int,
) -> bool:
    port_m = URL_PORT.match(text, pw_start, at)
    if port_m is None:
        return False
    if text.find("=", pw_start, at) != -1:
        return True
    port = port_m.group("port")
    authority = text[authority_start : pw_start - 1]
    return (
        scheme.lower() in ("http", "https")
        and ("." in authority or authority.lower() == "localhost")
        and len(port) <= 5
        and int(port) <= 65535
        and text.find("@", at + 1, slice_end) == -1
    )


def url_password_candidates(text: str):
    if "@" not in text or "://" not in text:
        return
    for token in _URL_TOKEN.finditer(text):
        tok_start, tok_end = token.span()
        first_scheme = text.find("://", tok_start, tok_end)
        if first_scheme == -1:
            continue
        next_at = text.find("@", first_scheme + 3, tok_end)
        if next_at == -1:
            continue
        scheme_iter = _URL_SCHEME.finditer(text, tok_start, tok_end)
        cur = next(scheme_iter, None)
        while cur is not None:
            nxt = next(scheme_iter, None)
            slice_start = cur.start()
            authority_start = cur.end()
            scheme = cur.group("scheme")
            slice_end = nxt.start() if nxt is not None else tok_end
            cur = nxt
            if next_at < slice_start:
                next_at = text.find("@", slice_start, tok_end)
                if next_at == -1:
                    break
            if next_at >= slice_end:
                continue
            prefix = URL_USERINFO_PREFIX.match(text, slice_start, slice_end)
            if prefix is None:
                continue
            pw_start = prefix.end()
            selected = _select_url_host(text, pw_start, slice_end)
            if selected is None:
                continue
            at, host_m = selected
            if at <= pw_start or _is_port_prefix(
                text, scheme, authority_start, pw_start, at, slice_end
            ):
                continue
            if match := URL_PASSWORD.match(text, slice_start, host_m.end("host")):
                yield match


def _private_keys(text: str):
    """PEM private key blocks, any size, in one pass. A BEGIN with no END redacts to the end of the text."""
    pos = 0
    while (begin := PEM_BEGIN.search(text, pos)) is not None:
        end = PEM_END.search(text, begin.end())
        if end is None:
            yield begin.start(), len(text)
            return
        yield begin.start(), end.end()
        pos = end.end()


def _jwt(value: str) -> bool:
    """Recognize JSON claims, including whitespace and short payloads; no signature verification."""
    header, payload, signature = value.split(".")
    try:
        raw_h = base64.b64decode(
            header + "=" * (-len(header) % 4), altchars=b"-_", validate=True
        )
        if not raw_h.lstrip().startswith(b"{"):
            return False
        raw_p = base64.b64decode(
            payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True
        )
        if not raw_p.lstrip().startswith(b"{"):
            return False
        head = json.loads(raw_h)
        claims = json.loads(raw_p)
    except (ValueError, binascii.Error, UnicodeDecodeError, RecursionError):
        return False
    return (
        isinstance(head, dict)
        and isinstance(head.get("alg"), str)
        and bool(head["alg"])
        and isinstance(claims, dict)
        and (bool(signature) or head["alg"] == "none")
    )


def _query_secrets(text: str):
    """(start, end, confidence) of each secret-named parameter value; confidence is 0 for a placeholder."""
    if "://" not in text or "?" not in text:
        return
    for url in URL.finditer(text):
        query = url.group().find("?")
        if query < 0:
            continue
        start = url.start() + query + 1
        end = text.find("#", start, url.end())
        for m in QUERY_VALUE.finditer(text[start : end if end >= 0 else url.end()]):
            name = unquote(m.group("key"))
            if name.lower() in {"key", "sig"} or secret_key(name):
                conf = value_confidence(unquote(m.group("s")), quoted=True)
                yield start + m.start("s"), start + m.end("s"), conf


def _cookie_ranges(text: str, lower: str, key_info: KeyInfo):
    ranges = (
        [(*m.span("s"), bool(m.group("set"))) for m in COOKIE_HEADER.finditer(text)]
        if "cookie" in lower
        else []
    )
    if key_info.is_cookie and COOKIE_PAIR.match(text):
        ranges.append((0, len(text), key_info.is_set_cookie))
    return ranges


def _has_valid_key_prefix(text: str, kw_start: int) -> bool:
    """Verify the keyword at kw_start starts a valid key name (boundary, delimiter, or camelCase)."""
    if kw_start == 0:
        return True
    prev = text[kw_start - 1]
    if not prev.isalnum():
        if prev not in "_.-":
            return True
        return _KV_PREFIX.search(text, max(0, kw_start - 49), kw_start) is not None
    if text[kw_start].isupper() and (prev.islower() or prev.isdigit()):
        return _KV_PREFIX.search(text, max(0, kw_start - 49), kw_start) is not None
    return False


def _collect_rules(rules: tuple, text: str, lower: str, out: list[tuple]) -> None:
    for kind, pattern, conf, group, literals in rules:
        for lit in literals:
            if lit in lower:
                for m in pattern.finditer(text):
                    s, e = m.span(group)
                    if s < e:
                        out.append((s, e, f"SECRET:{kind}", conf, "rule"))
                break


def _curl_passwords(text: str):
    """(start, end) of each password in curl -u/-U/--user/--proxy-user USER:PASSWORD."""
    seen = set()  # words already read, so a text full of "curl" is still read once
    read_to = 0
    for command in _CURL.finditer(text):
        pos = command.end()
        # A curl inside a word already read, as in "$(curl ...)", gets a bounded second reading.
        limit = len(text) if pos >= read_to else pos + 2048
        expects_user = False
        while word := _SHELL_WORD.match(
            text, _SHELL_GAP.match(text, pos, limit).end(), limit
        ):
            start, pos = word.span()
            read_to = max(read_to, pos)
            option = None if expects_user else _CURL_USER_OPTION.match(text, start, pos)
            if option or expects_user:
                value = option.end() if option else start
                if span := _password_span(text, value, pos):
                    yield span
            expects_user = option is not None and option.end() == pos
            if start in seen:
                break
            seen.add(start)


def _password_span(text: str, start: int, end: int) -> tuple[int, int] | None:
    """The part of a USER:PASSWORD shell word after the colon, without the quotes around it."""
    colon = text.find(":", start, end)
    if colon < 0:
        return None
    start_password, closing = colon + 1, text[end - 1]
    if closing in "\"'":
        if closing == text[start_password : start_password + 1] and end > colon + 2:
            start_password += 1  # user:'password'
            end -= 1
        elif closing == text[start]:
            end -= 1  # "user:password"
    return (start_password, end) if start_password < end else None


def _plausible_stripe(value: str) -> bool:
    prefix = next(
        (p for p in ("sk_live_", "rk_live_", "whsec_") if value.startswith(p)), ""
    )
    if not prefix or len(value) - len(prefix) < 20:
        return False
    for m in _STRIPE_SEGMENT.finditer(value, len(prefix)):
        segment = m.group()
        if sum(a.isdigit() != b.isdigit() for a, b in zip(segment, segment[1:])) >= 3:
            return True
        if (
            min(sum(c.isupper() for c in segment), sum(c.islower() for c in segment))
            >= len(segment) / 4
            and sum(a.isupper() != b.isupper() for a, b in zip(segment, segment[1:]))
            >= 3
        ):
            return True
    return False


def _literal_credential(value: str) -> tuple[str, float] | None:
    for kind, pattern, conf, _, _ in _CONCAT_PROVIDER_RULES:
        if (
            kind == "stripe-key"
            and value.startswith(("sk_live_", "rk_live_", "whsec_"))
            and not _plausible_stripe(value)
        ):
            continue
        if pattern.fullmatch(value):
            return kind, conf
    return None


def _collect_literal_credentials(text: str, out: list[tuple]) -> None:
    redacted_until = 0
    for m in _OVERLAPPING_LITERAL_WINDOWS.finditer(text):
        start, stop = m.span("window")
        if start < redacted_until:
            continue
        parts = list(_LITERAL.finditer(text, start, stop))
        values = [part.group()[1:-1] for part in parts]
        for end in range(len(parts), 1, -1):
            match = _literal_credential("".join(values[:end]))
            if match is not None:
                kind, conf = match
                redacted_until = parts[end - 1].end()
                out.append((start, redacted_until, f"SECRET:{kind}", conf, "rule"))
                break


def _collect(
    text: str,
    lower: str,
    key: str | None,
    key_info: KeyInfo,
    out: list[tuple],
) -> list[tuple[int, int]] | None:
    """Append credential candidates to out; return URL-password spans if computed."""
    has_dot = "." in text
    has_eq_col = "=" in text or ":" in text
    has_prov = (
        "_" in text
        or "-" in text
        or "$" in text
        or "A" in text
        or "SG." in text
        or "hv" in text
        or "xox" in text
    ) and _PROV_CS.search(text) is not None

    if has_dot and len(text) >= 15 and (dot_count := text.count(".")) >= 2:
        has_ewy = "ey" in text or "ew" in text
        has_ws_hdr = (
            "I" in text or "C" in text or "D" in text or "e3" in text
        ) and _JSON_OBJ_B64_DOT.search(text) is not None
        if has_ewy or has_ws_hdr:
            if dot_count >= 4:
                for start, end in _jwe_spans(text):
                    out.append((start, end, "SECRET:jwe", 0.95, "rule"))
            jwt_pat = _JWT_RULE if has_ws_hdr else _JWT_EW_RULE
            for m in jwt_pat.finditer(text):
                if _jwt(m.group()):
                    out.append((m.start(), m.end(), "SECRET:jwt", 0.95, "rule"))

    if has_prov:
        _collect_rules(_TOKEN_RULES, text, lower, out)
        if "_sk_live_" in text or "_rk_live_" in text:
            for m in _EMBEDDED_STRIPE.finditer(text):
                if _plausible_stripe(m.group()):
                    out.append((m.start(), m.end(), "SECRET:stripe-key", 0.9, "rule"))
    if "+" in text and ('"' in text or "'" in text):
        _collect_literal_credentials(text, out)

    if "-----" in text and "private key" in lower:
        for start, end in _private_keys(text):
            out.append((start, end, "SECRET:private-key", 0.99, "rule"))
    if "earer" in lower or "basic" in lower:
        _collect_rules(_AUTH_HEADER_RULES, text, lower, out)
    if "curl" in text and ":" in text:
        for start, end in _curl_passwords(text):
            value = text[start:end]
            command_output = value.startswith("$(") and CODE_CALL.fullmatch(value)
            if not command_output and value_confidence(value, quoted=True):
                out.append((start, end, "SECRET:basic-auth", 0.9, "rule"))

    cookie_ranges = (
        _cookie_ranges(text, lower, key_info)
        if ((has_eq_col and "cookie" in lower) or key_info.is_cookie)
        else []
    )
    for start, end, set_cookie in cookie_ranges:
        for i, m in enumerate(COOKIE_PAIR.finditer(text[start:end])):
            name = m.group("key").lower()
            if name in COOKIE_PREFERENCES or (
                set_cookie and i > 0 and name in COOKIE_ATTRIBUTES
            ):
                continue
            a, b = m.span(m.lastgroup)
            if m.lastgroup == "bare":
                b = a + len(m.group("bare").rstrip())
            if a < b and value_confidence(text[start + a : start + b], quoted=True):
                out.append((start + a, start + b, "SECRET:cookie", 0.97, "rule"))

    url_pw_spans: list[tuple[int, int]] | None = None
    if has_eq_col:
        query_secrets: list[tuple[int, int, float]] = []
        if "://" in text:
            if "hooks.slack.com" in lower or "discord" in lower:
                _collect_rules(_URL_WEBHOOK_RULES, text, lower, out)
            if "?" in text:
                query_secrets = list(_query_secrets(text))
                for start, end, conf in query_secrets:
                    if conf:
                        out.append((start, end, "SECRET:url-query", 0.97, "rule"))
            if "@" in text:
                url_pw_spans = []
                for m in url_password_candidates(text):
                    s, e = m.span("s")
                    if s < e:
                        url_pw_spans.append((s, e))
                        out.append((s, e, "SECRET:url-password", 0.97, "rule"))
        if _KW_PREFILTER.search(lower) is not None:
            if "passphrase" in lower:
                for m in PASSPHRASE_LINE.finditer(text):
                    value = m.group(1).rstrip()
                    if conf := value_confidence(value, quoted=False):
                        out.append(
                            (
                                m.start(1),
                                m.start(1) + len(value),
                                "SECRET:generic",
                                conf,
                                "keyword",
                            )
                        )
            kw_search, kw_target = (
                (_KW_ASSIGN.search, lower)
                if len(lower) == len(text)
                else (_KW_ASSIGN_CI.search, text)
            )
            pos = 0
            while (m := kw_search(kw_target, pos)) is not None:
                kw_start = m.start("kw")
                if not _has_valid_key_prefix(text, kw_start):
                    pos = m.end("kw")
                    continue
                val_m = _KV_VALUE.match(text, m.end())
                if val_m is None:
                    pos = m.end()
                    continue
                pos = val_m.end()
                group = val_m.lastgroup
                start, end = val_m.span(group)
                if cookie_ranges and any(a <= start < b for a, b, _ in cookie_ranges):
                    continue
                if query_secrets and any(a <= start < b for a, b, _ in query_secrets):
                    continue
                if (
                    group == "bare"
                    and text[end : end + 1] == "]"
                    and BRACKET_PLACEHOLDER.fullmatch(text, start, end + 1)
                ):
                    continue
                raw = val_m.group(group)
                if (
                    group == "bare"
                    and ("(" in raw or "[" in raw)
                    and (call_m := CODE_CALL.match(text, start)) is not None
                    and call_m.end() >= end
                ):
                    continue
                operator = text[m.end("kw") : start]
                code_assignment = (
                    operator[0].isspace()
                    and operator[-1].isspace()
                    and operator.strip() == "="
                )
                conf = value_confidence(
                    raw,
                    quoted=group != "bare",
                    code_assignment=code_assignment,
                )
                if conf:
                    out.append((start, end, "SECRET:generic", conf, "keyword"))

    if key_info.is_secret and not (cookie_ranges and key_info.is_cookie):
        value = text.strip()
        conf = value_confidence(value, quoted=True)
        if conf:
            start = text.index(value)
            out.append((start, start + len(value), "SECRET:generic", conf, "keyword"))

    return url_pw_spans


def find(text: str, key: str | None):
    """Yield (start, end, type, confidence, detector) candidates."""
    out: list[tuple] = []
    _collect(text, text.lower(), key, classify_key(key), out)
    yield from out
