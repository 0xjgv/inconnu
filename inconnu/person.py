"""Person names without a model: gazetteers of first names and surnames, titles, and name columns.

Gazetteers (folded to lowercase ASCII):
- US Census Bureau 1990 name files, public domain: https://www2.census.gov/topics/genealogy/1990surnames/
  (all first names; the 5,000 most common surnames)
- popular-names-by-country-dataset, CC0: https://github.com/sigpwned/popular-names-by-country-dataset
  (forenames from 106 countries, surnames from 75)
"""

from __future__ import annotations

import re
import unicodedata
from functools import cache
from importlib.resources import files

from ._keys import (
    CAMEL as CAMEL,
)
from ._keys import (
    COMPANY_KEY as COMPANY_KEY,
)
from ._keys import (
    NAME_KEY as NAME_KEY,
)
from ._keys import (
    TEAM_COLUMN as TEAM_COLUMN,
)
from ._keys import (
    KeyInfo,
    classify_key,
)

UPPER, LOWER = "A-ZÀ-ÖØ-ÞĀĆČĎĘĚŁŃŇŐŘŚŠŤŮŰŹŻŽ", "a-zß-öø-ÿāćčďęěłńňőřśšťůűźżž"
_MIXED_SURNAME_PREFIX = r"(?:Mc|Mac|De|Di|La|Le)"
WORD = re.compile(
    rf"(?<![\w])(?:{_MIXED_SURNAME_PREFIX}[{UPPER}][{LOWER}]+|[{UPPER}](?:[{LOWER}]+(?:['’-][{UPPER}]?[{LOWER}]+)?|['’][{UPPER}][{LOWER}]+))(?![\w])"
)  # Maria, Smith-Jones, O'Connor, McDonald
ASCII_WORD = re.compile(
    rf"(?:{_MIXED_SURNAME_PREFIX}[A-Z][a-z]+|[A-Z](?:[a-z]+(?:['-][A-Z]?[a-z]+)?|'[A-Z][a-z]+))(?![A-Za-z0-9_])"
)
ANY_CASE_WORD = re.compile(r"[^\W\d_]+(?:['’-][^\W\d_]+)?")
# Between first and last name: spaces, a middle initial, or a lowercase particle (van der, van 't, da, de la, bin).
PARTICLES = frozenset(
    "van von de da del della di dos das du le la ter ten der den het 't 's bin ibn al".split()
)
GAP = re.compile(
    rf"\s+(?:[{UPPER}]\.\s+|(?:(?:van|von|de|da|del|della|di|dos|das|du|le|la|ter|ten|der|den|het|'t|'s|bin|ibn|al)\s+){{1,2}})?"
)
TITLE_WORD = (
    r"(?:Mr|Mrs|Ms|Miss|Mx|Dr|Dra|Prof|Sir|Herr|Frau|Mme|Mlle|Sr|Sra|Srta|Dott(?:\.ssa)?|Sig(?:\.ra)?|Ing|Avv"
    r"|Dipl\.-Ing|Dipl\.-Inf|Dipl\.-Kfm|Dipl\.-Bw|Prof\.\s*Dr|Dr\.\s*med|pan|pani)"
)
TITLE = re.compile(rf"(?<![\w]){TITLE_WORD}\.?\s+$")
NAME_END = re.compile(r"(?:[ \t]*(?:\r?\n|$)|[.,;:!?](?=\s|$))")
POST_NOMINAL = re.compile(
    r"[ \t]+(?:B\.Sc\.|M\.Sc\.|B\.A\.|M\.A\.|Ph\.D\.|M\.D\.|LL\.M\.|MBA\.?|B\.Eng\.|M\.Eng\.|Jr\.|Sr\.|II|III)(?![\w])"
)
TRAILING_PARTICLE = re.compile(
    r"(?:,[ \t]+(?:van(?:\s+(?:de[nr]?|het|'t))?|de(?:\s+(?:la|los|las))?|ter|ten|den|der)(?![\w])"
    r"|[ \t]+(?:van(?:\s+(?:de[nr]?|het|'t))?|de(?:\s+(?:la|los|las))?|ter|ten|den|der)(?=[ \t]*(?:[,.;:!?\r\n]|$)))"
)
CORP_SUFFIX = re.compile(
    r"(?:,?[ \t]+)(?:S\.A\.R\.L\.|S\.A\.|S\.L\.|S\.r\.l\.|S\.p\.A\.|Sp\.\s*z\s*o\.o\.|GmbH|AG|KG|Ltd\.?|LLC|LLP|PLC|B\.V\.|N\.V\.|Inc\.?|Corporation|Corp\.?|Company|Co\.|Pvt\.|K\.K\.)(?![\w])",
    re.IGNORECASE,
)
HUMAN_ACTION_AFTER = re.compile(
    r"[ \t]+(?:\([A-Z][A-Za-z0-9 /&,-]{1,32}\)[ \t]+)?"
    r"(?:approved|reviewed|triaged|asked|reported|submitted|emailed|replied|signed|confirmed|escalated|merged|rotated|wrote|said|requested|created|closed|opened|fixed)\b"
)
BOUNDARY_CUES = "assigned to|reviewed by|triaged by|done by|owner:|reporter:|contact:|hi|dear|thanks|cc"
MEETING_CUE = "meeting notes:"
HUMAN_CUE = rf"(?i)(?:\b(?:{BOUNDARY_CUES})|{MEETING_CUE})"
HUMAN_CONTEXT = re.compile(HUMAN_CUE + r"\s+$")
ASCII_MENTION_CUE = re.compile(
    r"(?:assigned to|c(?:c|ontact:)|d(?:ear|one by)|hi|meeting notes:|owner:|re(?:porter:|viewed by)|t(?:hanks|riaged by))\s"
)
MENTION = re.compile(
    HUMAN_CUE
    + rf"[^\S\r\n]+(?=(?P<title>{TITLE_WORD}\.[ \t]+)?"
    + r"(?P<subject>[^,\r\n.!?;:，。！？；：]{1,100})(?:[,\r\n.!?;:，。！？；：]|$))"
)
NAME_JOINER = re.compile(r"['’\u200c\u200d-]")
ASCII_NAME_WORD = re.compile(r"[A-Za-z]+(?:['-][A-Za-z]+)*")
SLUG = re.compile(r"@?[^\W\d_][^\W_]*(?:[-_/][^\W_]+)*")
SUBJECT_WORD = re.compile(r"\S+")
_HAS_WS = re.compile(r"\s")
_SPACE_UPPER = re.compile(r" [A-Z]")
_WS_UPPER = re.compile(r"\s[A-Z]")
_SLUG_SPLIT = re.compile(r"[-_/]")

# Common organization nouns used as grammatical heads or modifiers. Capitalized
# English suffixes alone are ambiguous because they can be surnames.
TEAM_NOUNS = frozenset(
    "team squad group guild crew unit department org committee system "
    "security support platform build "
    "equipo équipe grupo equipe команда группа отдел служба فريق قسم टीम विभाग 팀".split()
)
JOINED_TEAM_NOUNS = ("团队", "團隊", "チーム")
TEAM_HEADS = frozenset(
    {
        "equipo",
        "équipe",
        "equipe",
        "grupo",
        "команда",
        "группа",
        "служба",
        "отдел",
        "فريق",
        "قسم",
    }
)
PLURAL_TEAM_HEADS = frozenset(
    {"team", "squad", "guild", "unit", "department", "committee"}
)
_ORG_SUFFIX_WORDS = frozenset(
    "Team Project "
    "Inc Corp Corporation Company Co Ltd Pvt Sp GmbH Group Holdings Technologies Technology Financial Bank "
    "Capital Partners Associates Labs Systems Solutions Software Security Services Consulting Media Health "
    "Insurance Motors Foods Energy Industries International Global Ventures".split()
)
_TRAILING_UI_WORDS = frozenset(
    "As Access Update Updates Review Request Admin Admins Settings Report Rule Scan Issue".split()
)
NOT_SURNAME = _ORG_SUFFIX_WORDS | _TRAILING_UI_WORDS
_ORG_SUFFIX_FOLD = frozenset(w.casefold() for w in _ORG_SUFFIX_WORDS)
_TRAILING_UI_FOLD = frozenset(w.casefold() for w in _TRAILING_UI_WORDS)
_NOT_SURNAME_FOLD = _ORG_SUFFIX_FOLD | _TRAILING_UI_FOLD
_CORP_SUFFIX_WORDS = frozenset(
    "inc corp corporation company co ltd llc llp plc pvt gmbh ag kg sp".split()
)
_POST_NOMINAL_HEADS = frozenset({"Ph", "Jr", "Sr"})
_NON_PERSON_NAME_SUFFIXES = (
    "tion",
    "sion",
    "ment",
    "ness",
    "ity",
    "ing",
    "less",
    "ware",
    "board",
    "portal",
)
_NON_PERSON_LONG_SUFFIXES = ("able", "ible", "ive", "ous", "ful", "als")
_NON_PERSON_NAME_WORDS = frozenset(
    "dashboard portal billing customer credentials scripting injection traversal redirect forgery "
    "disclosure exposure validation encryption bypass overflow escalation misconfiguration "
    "broken hardcoded cross site web cloud app api core infra ops analytics payments platform "
    "service engine console gateway cluster pipeline storage network database monitor scanner "
    "tracker widget module plugin theme layout template "
    "studio compose checkout primary rails server build batch".split()
)
# Tech words that can also be a person's first name or surname.
_AMBIGUOUS_TECH_WORDS = frozenset("spring cloud boot kafka edge branch".split())
# Software vendor words with zero overlap with _FIRST_NAMES or _SURNAMES.
_TECH_VENDOR_WORDS = frozenset("apache google".split())
_MIXED_SURNAME_PART = re.compile(r"^(?:Mc|Mac|De|Di|La|Le)[A-Z][a-z]+$")
_TECH_TOKEN_SPLIT = re.compile(r"[-'’]")
_PROSE_LEADIN = frozenset(
    "hi dear thanks thank hello hey contact ask call email ping notify notified escalated from by to cc meeting review approved".split()
)
# code_words.txt: lowercase words frequent in real source code (else, will, case, mark), counted over the dev
# environment's site-packages, not the eval data. A name that is also such a word needs a known, uncommon partner.


@cache
def wordlist(resource: str) -> frozenset[str]:
    return frozenset(files("inconnu").joinpath("data", resource).read_text().split())


_FIRST_NAMES = wordlist("first_names.txt")
_SURNAMES = wordlist("surnames.txt")
_CODE_WORDS = wordlist("code_words.txt")
_COMPUTING_NOUNS = (_NON_PERSON_NAME_WORDS | TEAM_NOUNS | _TRAILING_UI_FOLD) - _SURNAMES


def _fold(word: str) -> str:
    if word.isascii():
        return word.lower()
    return (
        unicodedata.normalize("NFKD", word).encode("ascii", "ignore").decode().lower()
    )


def _in_set(word: str, names: frozenset[str]) -> bool:
    return _fold(word) in names or (
        "-" in word and _fold(word.split("-", 1)[0]) in names
    )


def _common(word: str) -> bool:
    return _fold(word) in _CODE_WORDS


def _is_tech_shape(tok: str) -> bool:
    if any(c.isdigit() for c in tok):
        return True
    return not tok.isupper() and any(
        any(c.isupper() for c in p[1:]) and _MIXED_SURNAME_PART.match(p) is None
        for p in _TECH_TOKEN_SPLIT.split(tok)
    )


def _is_computing_noun(word: str) -> bool:
    low, cn = _fold(word), _COMPUTING_NOUNS
    return low not in _SURNAMES and (
        low in cn
        or (len(low) >= 5 and low.endswith("ies") and f"{low[:-3]}y" in cn)
        or (len(low) >= 5 and low.endswith("es") and low[:-2] in cn)
        or (len(low) >= 4 and low.endswith("s") and low[:-1] in cn)
    )


def _is_product_phrase(words: list[str], tokens: list[str] | None = None) -> bool:
    if tokens and any(
        _is_tech_shape(t)
        and not any(
            j != idx and (_in_set(o, _FIRST_NAMES) or _in_set(o, _SURNAMES))
            for j, o in enumerate(tokens)
        )
        for idx, t in enumerate(tokens)
    ):
        return True
    if _is_computing_noun(words[-1]):
        return True
    return all(
        (low := _fold(w)) in _AMBIGUOUS_TECH_WORDS
        or low in _TECH_VENDOR_WORDS
        or (low in _CODE_WORDS and low not in _FIRST_NAMES)
        or _is_computing_noun(w)
        for w in words
    )


def _unicode_name(value: str) -> bool:
    """Check a name-shaped value with combining marks and optional joiners."""
    words = value.split()
    if not 1 <= len(words) <= 5:
        return False
    if value.isascii():
        return all(ASCII_NAME_WORD.fullmatch(word) for word in words)
    return all(
        part
        and part[0].isalpha()
        and all(c.isalpha() or unicodedata.category(c).startswith("M") for c in part)
        for word in words
        for part in NAME_JOINER.split(word)
    )


def _acronym(word: str) -> bool:
    # An internal vowel makes an all-caps spelling such as JON plausible as a name.
    return (
        3 <= len(word) <= 5
        and word.isascii()
        and word.isalpha()
        and word.isupper()
        and all(c not in "AEIOU" for c in word[:-1])
    )


def _team_subject(value: str) -> bool:
    """Keep a subject only when it carries evidence of an organizational role."""
    if value.islower() and SLUG.fullmatch(value):
        parts = _SLUG_SPLIT.split(value.removeprefix("@"))
        if "/" in value or (
            len(parts) > 1
            and (
                (value.startswith("@") and parts[-1] == "team")
                or (parts[0] in TEAM_NOUNS and parts[-1] in TEAM_NOUNS)
            )
        ):
            return True
    words = value.split()
    if len(words) == 1:
        return (
            _acronym(words[0])
            or value in PLURAL_TEAM_HEADS
            or value.endswith(JOINED_TEAM_NOUNS)
            and _unicode_name(value)
        )
    first, last = words[0], words[-1]
    first_fold, last_fold = first.casefold(), last.casefold()
    if (first_fold in TEAM_HEADS or first_fold in TEAM_NOUNS) and _unicode_name(value):
        return True
    tail = last_fold.removesuffix("s")
    if tail != last_fold and tail in PLURAL_TEAM_HEADS:
        return True
    return (last_fold in TEAM_NOUNS or tail in TEAM_NOUNS) and (
        first_fold == "the"
        or first_fold in TEAM_NOUNS
        or _acronym(first)
        or not any(c.isupper() or c.islower() for c in last)
    )


def _person_subject(subject: str, title: str | None) -> bool:
    """Whether a non-team subject after a cue is a name, not prose such as "for your help"."""
    if not (_unicode_name(subject) or SLUG.fullmatch(subject)):
        return False
    if title or not subject.isascii() or subject.startswith("@"):
        return True
    words = subject.split()
    first, last = words[0], words[-1]
    if _common(first):
        if _in_set(last, _SURNAMES) and not _common(last):
            return True
        # Known first name colliding with a code word (Max, Mark) followed by an uncommon surname.
        return (
            len(words) >= 2
            and first[0].isupper()
            and last[0].isupper()
            and _in_set(first, _FIRST_NAMES)
            and not _common(last)
            and last.casefold() not in _NOT_SURNAME_FOLD
            and last.casefold() not in TEAM_NOUNS
        )
    # ASCII needs a cased multi-word name or a known first name.
    return (first[0].isupper() and len(words) > 1) or _in_set(first, _FIRST_NAMES)


def _extend_span(text: str, end: int) -> int:
    # Handle MENTION stopping at '.' inside post-nominals such as "Ph.D.", "Jr.", "Sr.", "MBA.".
    if text[end : end + 3] == ".D." and text[max(0, end - 2) : end] == "Ph":
        end += 3
    elif text[end : end + 1] == "." and (
        text[max(0, end - 2) : end] in {"Jr", "Sr"}
        or text[max(0, end - 3) : end] == "MBA"
    ):
        end += 1
    if m_post := POST_NOMINAL.match(text, end):
        end = m_post.end()
    if m_part := TRAILING_PARTICLE.match(text, end):
        end = m_part.end()
    return end


def _mentions(text: str):
    """Yield contextual subject offsets and whether the subject is a team."""
    for m in MENTION.finditer(text):
        raw = m["subject"].rstrip()
        words = list(SUBJECT_WORD.finditer(raw))
        if not words:
            continue
        # Cased names often end before a lowercase prose continuation. Preserve
        # name particles that the ordinary name matcher already understands.
        first = words[0].group()
        title = m["title"]
        cased_start = first[0].isupper()
        org_head = not title and first.casefold() in TEAM_HEADS
        end = words[0].end()
        for i, word in enumerate(words[1:5], 1):
            current = word.group()
            if (
                (current.islower() or current in ("'t", "'s"))
                and current.casefold() not in TEAM_NOUNS
                and not org_head
            ):
                if cased_start and not (
                    i + 1 < len(words)
                    and (
                        GAP.fullmatch(raw, words[i - 1].end(), words[i + 1].start())
                        or (
                            i + 2 < len(words)
                            and GAP.fullmatch(
                                raw, words[i - 1].end(), words[i + 2].start()
                            )
                        )
                    )
                ):
                    break
                if not (cased_start or title) and _team_subject(raw[:end]):
                    break
            end = word.end()
        # Longer uncased clauses have no reliable subject boundary.
        if len(words) > 5 and end == words[4].end() and not cased_start:
            continue
        subject = raw[:end]
        team = not title and _team_subject(subject)
        if team or _person_subject(subject, title):
            span_end = m.start("subject") + end
            if not team:
                n_subject_words = len(subject.split())
                if words[n_subject_words - 1].group().rstrip(
                    ".,"
                ).casefold() in _CORP_SUFFIX_WORDS or any(
                    CORP_SUFFIX.match(text, m.start("subject") + word.end()) is not None
                    for word in words[:n_subject_words]
                ):
                    continue
                span_end = _extend_span(text, span_end)
            yield (
                m.start("title") if title else m.start("subject"),
                span_end,
                team,
            )


def _ends_with_org(text: str, word_m: re.Match[str]) -> bool:
    return (
        word_m.group().casefold() in _ORG_SUFFIX_FOLD
        or text[word_m.end() : word_m.end() + 2] == " &"
        or CORP_SUFFIX.match(text, word_m.end()) is not None
    )


def _bare_name_column(stripped: str, words: list[str]) -> bool:
    """Two or three TitleCase words (with optional lowercase name particles) in a bare 'name' column."""
    tokens = stripped.split()
    if not 2 <= len(tokens) <= 4 or len(" ".join(words)) < len(stripped) - 2:
        return False
    cap_words = 0
    for tok in tokens:
        if tok in PARTICLES:
            continue
        if not (tok[0].isupper() and any(c.islower() for c in tok[1:])):
            return False
        low = _fold(tok)
        if (
            low in _NOT_SURNAME_FOLD
            or low in _CODE_WORDS
            or tok.casefold() in TEAM_NOUNS
            or low in _NON_PERSON_NAME_WORDS
        ):
            return False
        if (
            low not in _FIRST_NAMES
            and low not in _SURNAMES
            and (
                "-" in tok
                and any(
                    p in _CODE_WORDS or p in _NON_PERSON_NAME_WORDS
                    for p in low.split("-")
                )
                or low.endswith(_NON_PERSON_NAME_SUFFIXES)
                or (len(low) >= 7 and low.endswith(_NON_PERSON_LONG_SUFFIXES))
            )
        ):
            return False
        cap_words += 1
    return cap_words >= 2


def _collect(
    text: str,
    lower: str,
    is_ascii: bool,
    key: str | None,
    key_info: KeyInfo,
    out: list[tuple],
) -> None:
    """Append person-name candidates to out."""
    if key_info.person_skip:
        return
    if key_info.is_assignee_type and text.strip().casefold() in TEAM_NOUNS:
        return
    if key_info.is_name:
        stripped = text.strip()
        words = ANY_CASE_WORD.findall(
            stripped
        )  # name columns also hold JOHN SMITH and john smith
        named = key_info.is_named_col
        if (
            not named
            and 1 <= len(words) <= 5
            and _is_product_phrase(words, stripped.split())
        ):
            return
        unicode_name = (
            named
            and not stripped.isascii()
            and _unicode_name(stripped)
            and not any(w.casefold() in _NOT_SURNAME_FOLD for w in stripped.split())
        )
        if CORP_SUFFIX.search(stripped) is None and (
            unicode_name
            or (not named and _bare_name_column(stripped, words))
            or (
                1 <= len(words) <= 5
                and len(" ".join(words)) >= len(stripped) - 8
                and not any(
                    w.casefold() in _NOT_SURNAME_FOLD for w in words
                )  # Acme Corp under full_name
                and (
                    (len(words) == 1 and key_info.is_single_name_part)
                    or _in_set(words[0], _FIRST_NAMES)
                    or (len(words) >= 2 and (named or _in_set(words[-1], _SURNAMES)))
                )
            )
        ):
            start = text.index(stripped)
            out.append((start, start + len(stripped), "PERSON", 0.9, "names"))
            return

    # Every prose match needs whitespace between a cue, title, or name words.
    if " " not in text and _HAS_WS.search(text) is None:
        return
    # Use the ASCII cue check only on ASCII input. Unicode case-insensitive
    # matches and whitespace go through the original matcher.
    if not is_ascii:
        has_cue = True
    elif (
        "ner:" in lower
        or "ter:" in lower
        or "act:" in lower
        or "tes:" in lower
        or " by" in lower
        or "hi" in lower
        or "cc" in lower
        or "dear" in lower
        or "thanks" in lower
        or "assigned to" in lower
    ):
        has_cue = ASCII_MENTION_CUE.search(lower) is not None
    else:
        has_cue = False
    teams: list[tuple[int, int]] = []
    if has_cue:
        for start, end, team in _mentions(text):
            if team:
                teams.append((start, end))
            else:
                out.append((start, end, "PERSON", 0.85, "names"))
    if is_ascii and lower == text:  # WORD always starts with an uppercase letter.
        return
    # Unkeyed, cue-free ASCII prose needs whitespace before an uppercase word (Title Last or First Last).
    if is_ascii and not has_cue:
        ws_up = _SPACE_UPPER if text.isprintable() else _WS_UPPER
        if ws_up.search(text) is None:
            return

    word_pattern = ASCII_WORD if is_ascii else WORD

    def _scan_words(start: int, stop: int | None = None) -> list[re.Match[str]]:
        matches = (
            word_pattern.finditer(text, start)
            if stop is None
            else word_pattern.finditer(text, start, stop)
        )
        if not is_ascii:
            return list(matches)
        return [
            m
            for m in matches
            if (st := m.start()) == 0
            or not (text[st - 1].isalnum() or text[st - 1] == "_")
        ]

    if teams:
        words_m: list[re.Match[str]] = []
        pos = 0
        for s, e in teams:
            words_m.extend(_scan_words(pos, s))
            pos = e
        words_m.extend(_scan_words(pos))
    else:
        words_m = _scan_words(0)
        if not words_m:
            return
        if len(words_m) == 1:
            first_w = words_m[0]
            start = first_w.start()
            if start and text[start - 1].isspace():
                title = TITLE.search(text, max(0, start - 14), start)
                if title:
                    end = _extend_span(text, first_w.end())
                    if CORP_SUFFIX.match(text, end) is None:
                        out.append((title.start(), end, "PERSON", 0.9, "names"))
            return

    n_words = len(words_m)
    i = 0
    while i < n_words:
        word = words_m[i]
        start = word.start()
        # The longest run of capitalized words joined by name gaps, up to four.
        j = i
        while (
            j + 1 < n_words
            and j - i < 3
            and text[words_m[j].end()].isspace()
            and GAP.fullmatch(text, words_m[j].end(), words_m[j + 1].start())
        ):
            j += 1
        title = (
            TITLE.search(text, max(0, start - 14), start)
            if start and text[start - 1].isspace()
            else None
        )
        if title:
            # The title's own word, then only words that are known names: "Mr. Smith Approved Review" -> "Mr. Smith".
            last = i
            while (
                last < j
                and (
                    _in_set(words_m[last + 1].group(), _FIRST_NAMES)
                    or _in_set(words_m[last + 1].group(), _SURNAMES)
                )
                and not _common(words_m[last + 1].group())
            ):
                last += 1
            # A title can introduce an unlisted surname when it closes the capitalized run or clause.
            if (
                last == i
                and j > i
                and words_m[i + 1].group().casefold() not in _NOT_SURNAME_FOLD
                and not _common(words_m[i + 1].group())
                and not _common(word.group())
                and word.group().casefold() not in _NOT_SURNAME_FOLD
                and (
                    j == i + 1
                    or (
                        _in_set(word.group(), _FIRST_NAMES)
                        and NAME_END.match(text, words_m[i + 1].end()) is not None
                    )
                )
            ):
                last = i + 1
            end = _extend_span(text, words_m[last].end())
            if CORP_SUFFIX.match(text, end) is not None:
                i = last + 1
                continue
            out.append((title.start(), end, "PERSON", 0.9, "names"))
            i = last + 1
            continue
        if j == i:
            i += 1
            continue
        # Don't let post-nominal heads ("Ph" in "Ph.D.", "Jr" in "Jr.", "Sr" in "Sr.") replace the surname.
        post_trimmed = 0
        if (
            j > i
            and words_m[j].group() in _POST_NOMINAL_HEADS
            and POST_NOMINAL.match(text, words_m[j - 1].end()) is not None
        ):
            j -= 1
            post_trimmed = 1
        if j == i:
            i += 1
            continue
        first, last_w = word.group(), words_m[j].group()
        if first.lower() in {"hi", "dear", "thanks"} and j > i + 1:
            i += 1
            continue
        run_end = j
        if _ends_with_org(text, words_m[j]):
            i = run_end + 1 + post_trimmed
            continue
        while j > i and words_m[j].group().casefold() in _TRAILING_UI_FOLD:
            j -= 1
        if j != run_end:
            if j == i or _ends_with_org(text, words_m[j]):
                i = run_end + 1 + post_trimmed
                continue
            last_w = words_m[j].group()
        known_first = _in_set(first, _FIRST_NAMES)
        known_last = _in_set(last_w, _SURNAMES) and not _common(last_w)
        if (
            not known_first
            and j > i + 1
            and (_common(first) or first.lower() in _PROSE_LEADIN)
            and _in_set(words_m[i + 1].group(), _FIRST_NAMES)
        ):
            i += 1  # "Thanks Maria Gonzalez": start the name at Maria
            continue
        end = _extend_span(text, words_m[j].end())
        if (
            _is_product_phrase([m.group() for m in words_m[i : j + 1]])
            or (not known_last and _common(first))
            or (
                not known_first
                and (_common(last_w) or _fold(last_w) in _AMBIGUOUS_TECH_WORDS)
            )
        ):
            conf = 0.0
        elif (
            has_cue
            and first.casefold() not in _NOT_SURNAME_FOLD
            and HUMAN_CONTEXT.search(text, max(0, start - 48), start)
        ):
            conf = 0.85
        elif known_first:
            conf = 0.9 if known_last else 0.7
        elif known_last:
            conf = 0.6  # unknown first name before a known surname: uncertain
        elif (
            first.casefold() not in _NOT_SURNAME_FOLD
            and first.casefold() not in TEAM_NOUNS
            and last_w.casefold() not in TEAM_NOUNS
            and HUMAN_ACTION_AFTER.match(text, end) is not None
        ):
            conf = 0.75
        else:
            conf = 0.0
        if conf:
            out.append((start, end, "PERSON", conf, "names"))
            i = run_end + 1 + post_trimmed
        else:
            i += 1


def find(text: str, key: str | None):
    """Yield (start, end, type, confidence, detector) candidates."""
    out: list[tuple] = []
    _collect(text, text.lower(), text.isascii(), key, classify_key(key), out)
    yield from out
