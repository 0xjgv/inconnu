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
_HAS_WS = re.compile(r"[\s\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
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
_SURNAME_PREFIX = re.compile(
    r"^(?:Mc|Mac|De|Di|La|Le|Van|Von|Fitz|Du|St|O|Al|El|Ben|N|D)[A-Z][a-z]+(?:[A-Z][a-z]+)*$|^(?:Mc|Mac|Van|Von|De|Di|Du|La|Le|Fitz)[A-Z]{3,}$"
)
_CAP_PART = re.compile(r"[A-Z][a-z]+")
_DIGIT_OR_ACRONYM = re.compile(r"\d|[A-Z]{2}")
_TECH_TOKEN_SPLIT = re.compile(r"[-'’.]")
_DEGREES = frozenset(
    "PhD DPhil MPhil EdD MEd BEd PsyD PharmD DSc MSc BSc MEng BEng CEng BTech MTech MRes".split()
)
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
_COMPUTING_NOUNS = (_NON_PERSON_NAME_WORDS | _TRAILING_UI_FOLD) - _SURNAMES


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


def _is_mixed_surname(tok: str) -> bool:
    """AlMansoori, MacLeòid: accents are dropped and case is kept."""
    plain = unicodedata.normalize("NFKD", tok).encode("ascii", "ignore").decode()
    return _SURNAME_PREFIX.match(plain) is not None


def _is_tech_shape(tok: str) -> bool:
    if any(c.isdigit() for c in tok):
        return True
    return not tok.isupper() and any(
        any(c.isupper() for c in p[1:]) and not _is_mixed_surname(p)
        for p in _TECH_TOKEN_SPLIT.split(tok)
        if p.strip("()") not in _DEGREES
    )


def _has_tech_shapes(tokens: list[str]) -> bool:
    """One mixed-case word can be a given name (AbdulRehman, JiHoon), so it takes a digit, an acronym or a second."""
    shaped = [t for t in tokens if _is_tech_shape(t)]
    return len(shaped) >= 2 or any(_DIGIT_OR_ACRONYM.search(t) for t in shaped)


def _has_name_evidence(tok: str) -> bool:
    c = tok.strip(",.;:()\"'’")
    if _in_set(c, _FIRST_NAMES) or _in_set(c, _SURNAMES) or _is_mixed_surname(c):
        return True
    parts = _CAP_PART.findall(c)
    return (
        len(parts) >= 2
        and "".join(parts) == c
        and all(_in_set(p, _FIRST_NAMES) or _in_set(p, _SURNAMES) for p in parts)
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
    if len(words) < 2:
        return False
    if (
        tokens
        and len(tokens) <= 5
        # "NWOSU,Chinedu" and "Mensah, PhD": commas order people, not product names.
        and not any("," in t or ";" in t for t in tokens)
        # A later mixed-case token can be a qualification: "Kwame Mensah MEd".
        and _has_tech_shapes(tokens[:2])
        and not any(_has_name_evidence(t) for t in (*tokens, *words))
    ):
        return True
    if _is_computing_noun(words[-1]):
        # "David Okafor Server" holds a full name; "Logan Server" and "Spring Cloud Gateway" do not.
        return len(words) < 3 or _is_product_phrase(words[:-1])
    return all(
        (low := _fold(w)) in _AMBIGUOUS_TECH_WORDS
        or low in _TECH_VENDOR_WORDS
        or (low in _CODE_WORDS and low not in _FIRST_NAMES and low not in _SURNAMES)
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
        product_cell = (
            not named
            and 1 <= len(words) <= 5
            and _is_product_phrase(words, stripped.split(None, 6))
        )
        unicode_name = (
            named
            and not stripped.isascii()
            and _unicode_name(stripped)
            and not any(w.casefold() in _NOT_SURNAME_FOLD for w in stripped.split())
        )
        if (
            not product_cell
            and CORP_SUFFIX.search(stripped) is None
            and (
                unicode_name
                or (not named and _bare_name_column(stripped, words))
                or (not named and not is_ascii and _bare_non_latin_name(stripped))
                or (
                    1 <= len(words) <= 5
                    and len(" ".join(words)) >= len(stripped) - 8
                    and not any(
                        w.casefold() in _NOT_SURNAME_FOLD for w in words
                    )  # Acme Corp under full_name
                    and (
                        (len(words) == 1 and key_info.is_single_name_part)
                        or _in_set(words[0], _FIRST_NAMES)
                        or (
                            len(words) >= 2 and (named or _in_set(words[-1], _SURNAMES))
                        )
                    )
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
    if not is_ascii and _NON_LATIN.search(text) is not None:
        _collect_non_latin(text, out)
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
        has_human_ctx = bool(
            has_cue
            and first.casefold() not in _NOT_SURNAME_FOLD
            and HUMAN_CONTEXT.search(text, max(0, start - 48), start)
        )
        has_human_action = (
            first.casefold() not in _NOT_SURNAME_FOLD
            and first.casefold() not in TEAM_NOUNS
            and last_w.casefold() not in TEAM_NOUNS
            and HUMAN_ACTION_AFTER.match(text, end) is not None
        )
        suppress = (
            not has_human_ctx
            and not has_human_action
            and (
                _is_product_phrase([m.group() for m in words_m[i : j + 1]])
                or (not known_first and _fold(last_w) in _AMBIGUOUS_TECH_WORDS)
            )
        )
        if (
            suppress
            or (not known_last and _common(first))
            or (not known_first and _common(last_w))
        ):
            conf = 0.0
        elif has_human_ctx:
            conf = 0.85
        elif known_first:
            conf = 0.9 if known_last else 0.7
        elif known_last:
            conf = 0.6  # unknown first name before a known surname: uncertain
        elif has_human_action:
            conf = 0.75
        else:
            conf = 0.0
        if conf:
            out.append((start, end, "PERSON", conf, "names"))
            i = run_end + 1 + post_trimmed
        else:
            i += 1


# Non-Latin word lists (surnames, Arabic given names, labels, titles, human-action verbs,
# and non-person words): written from general knowledge, no third-party dataset.
_ZH_SUR_STR = (
    "王李张刘陈杨黄赵周吴徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余"
    "杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
)
_ZH_SURNAMES = frozenset(_ZH_SUR_STR)
_ZH_CSUR = "欧阳|司马|上官|诸葛|东方|独孤|皇甫|慕容|夏侯|司徒|司空|令狐|宇文|长孙|尉迟"
_ZH_COMPOUND_SURNAMES = frozenset(_ZH_CSUR.split("|"))
_ZH_NON_NAMES = frozenset(
    "高兴 方法 方案 方式 方面 方向 方针 白色 白天 白名单 白皮书 王国 王朝 王牌 王室 高速 高管 高校 "
    "高度 高效 高级 程序 程度 程式 任务 任何 任意 范围 范例 文档 文件 文本 文字 文章 文化 "
    "顾客 顾问 董事 金融 金额 金属 金色 周期 周末 周围 周边 周年 韩国 韩语 逻辑 余额 许可 "
    "许多 雷达 常规 常量 常见 官方 马上 马路 马达 于是 如何 曾经 容易 交易 依赖 历史 武器 "
    "黎明 桥梁 夏天 夏季 付款 付费 谢谢 感谢 陆续 陆地 黄金 黄色 石油 石头 团队 團隊 部门 "
    "系统 平台 服务 公司 集团 中心 这位 那位 一位 各位 某位 语文 数学 英语 物理 化学 地理 "
    "音乐 体育 美术 老师 同学 大家 客户 用户 "
    "未知 暂无 待定 空缺 未填 未填写 未指定 不详 匿名 保密 "
    "武汉 苏州 郑州 沈阳 石家庄 徐州 金华 江门 唐山 黄山 江苏 江西 陕西 "
    "北京 上海 广州 深圳 成都 重庆 杭州 南京 西安 天津 长沙 青岛 宁波 无锡 "
    "合肥 昆明 大连 福州 厦门 济南 温州 太原 南昌 贵阳 南宁 香港 澳门 台湾".split()
)
_ZH_WEEKDAY = re.compile(
    r"周[一二三四五六日天几][早晚上下前后内起会再要将才就也都需应能可刚先]?"
)
_ZH_BAD_PRE = "这位|那位|一位|各位|某位|请通知|通知|联系|感谢|关于|请问|请找|请向|请给"
_ZH_PRE = "由|请|让|叫|找|向|给|通知|联系|感谢|关于|今天|昨天|刚才|随后"
_ZH_VERBS = (
    "提交|审批|批准|审核|审查|确认|回复|发送|转发|合并|修复|解决|关闭|打开|创建|更新|修改|删除|"
    "部署|发布|签字|签署|报告|汇报|反馈|通知|联系|询问|请求|申请|负责|处理|完成|检查|核对|验证|"
    "测试|撰写|编写|评论|指派|分配|升级|回滚|轮换|指出|表示|问道"
)
_JA_SUR_STR = (
    "佐々木|長谷川|五十嵐|久保田|小野寺|宇都宮|東海林|大久保|小笠原|日比野|"
    "佐藤|鈴木|高橋|田中|伊藤|渡辺|山本|中村|小林|加藤|吉田|山田|山口|松本|井上|"
    "木村|斎藤|清水|山崎|池田|橋本|阿部|石川|山下|中島|石井|小川|前田|岡田|藤田|"
    "後藤|近藤|村上|遠藤|青木|坂本|福田|太田|西村|藤井|金子|岡本|藤原|中野|三浦|松田|竹内|中川"
)
_JA_SURNAMES = frozenset(_JA_SUR_STR.split("|"))
_JA_NON_NAMES = frozenset(
    "お客 皆 お父 お母 お兄 お姉 おじ おば お子 奥 神 王 御社 貴社 本社 当社 弊社 担当 "
    "担当者 店員 大家 社長 部長 課長 係長 店長 役員 社員 会員 顧客 取引先 関係 疲れ 苦労 "
    "世話 陰 お陰 お疲れ ご苦労 お世話 お待たせ ご馳走 各位 ご担当 ご担当者 関係各位 高速道路 "
    "本人 契約者 利用者 申込者 購入者 参加者 受取人 "
    "未定 不明 未入力 未設定 未確認 匿名 非公開 無し".split()
)
_JA_PART = "が|は|を|に|の|で|へ|と|も|から|まで|より|たち|達|宛|方"
_JA_VERBS = (
    "承認|確認|修正|対応|提出|報告|送信|返信|作成|更新|削除|公開|完了|解決|署名|"
    "レビュー|デプロイ|マージ|担当|申請|連絡|質問|依頼"
)
_CJK_LABELS = (
    "姓名|名字|联系人|負責人|负责人|提交人|作者|审批人|审核人|创建人|申请人|收件人|发件人|"
    "担当者|氏名|お名前|名前|申請者|承認者|作成者|連絡先"
)
_CJK_ORG_SUFFIX = tuple(
    "团队 團隊 チーム グループ システム 会社 株式会社 公司 集团 部门 部門 中心 系统 平台 服务 "
    "大学 学校 病院 医院 銀行 银行 道路 高速 王国 政府 協会 协会 担当 担当者 各位 社長 部長 "
    "課長 係長 店長 役員 社員 会員 顧客 県 府 市 東京都 "
    "営業所 事務所 研究所 営業部 総務部 人事部 経理部 開発部 技術部 一部 二部 三部 一課 二課 三課 "
    "駅 役所 株 店 校 園 庁 署 館 神社 ビル ホテル 高校 中学 小学".split()
)
_KO_SUR_STR = (
    "김이박최정강조윤장임한오서신권황안송전홍유고문양손배백허남심노하곽성차주류"
)
_KO_SURNAMES = frozenset(_KO_SUR_STR)
_KO_CSUR = "남궁|선우|제갈|황보|사공"
_KO_COMPOUND_SURNAMES = frozenset(_KO_CSUR.split("|"))
_KO_NON_NAMES = frozenset(
    "고객 회원 손 선생 사장 대표 팀장 부장 과장 대리 주임 이사 회장 원장 교수 박사 "
    "부모 어머 아버 할머 할아버 형 누 언니 동생 하나 하느 부처 스 신부 목사 직원 "
    "관리자 담당자 사용자 운영자 개발자 작성자 신청자 수신자 발신자 여러분 김치 이것 "
    "이용자 방문자 가입자 구매자 판매자 참여자 참가자 구독자 소비자 제공자 요청자 승인자 검토자 "
    "결제자 지원자 후보자 당사자 관계자 책임자 보호자 대리자 "
    "신청인 대리인 수취인 발신인 수신인 보증인 증인 본인 타인 성인 법인 외국인 내국인 일반인 "
    "임원 사원 대원 요원 연구원 공무원 상담원 승객 학생 대학생 "
    "없음 미정 미상 미입력 미확인 해당없음 비공개 익명 공란 미지정 알수없음 테스트 임시 기본값 "
    "그것 저것 정보 정부 이메일 인터넷 이미지 이벤트 인프라 박물관 강아지 한국어 문서 "
    "서명 안내 오류 시스템 서비스 컴퓨터 데이터 팀 부서 그룹 회사 센터 기관 "
    "서울 부산 대구 인천 광주 대전 울산 세종 제주 수원 성남 고양 용인 청주 전주 창원 "
    "포항 천안 안산 안양 화성 김해 김포 파주 강남 강북 서초 송파 마포 종로 "
    "서울시 부산시 대구시 인천시 광주시 대전시 울산시 세종시 제주시".split()
)
_KO_ORG_SUFFIX = ("팀", "부서", "그룹", "회사", "센터", "기관")
_KO_LABELS = "이름|성명|담당자|작성자|승인자|검토자|연락처|신청자|수신자|발신자"
_KO_PART = "이|가|은|는|을|를|께|께서|에게|한테|의|과|와|도|만|부터|까지|로|으로"
_KO_VERBS = (
    "해결|승인|검토|수정|제출|확인|보고|전달|작성|배포|병합|요청|응답|회신|서명|"
    "완료|생성|삭제|업데이트|처리|담당|리뷰|문의|공유|발송|적용"
)
_AR_GIVEN_STR = (
    "أحمد|محمد|علي|حسن|حسين|خالد|عمر|طارق|يوسف|إبراهيم|سعيد|ناصر|فيصل|سلمان|كريم|رامي|"
    "سامي|زياد|مصطفى|محمود|ياسر|وليد|هشام|ماجد|باسم|فهد|راشد|عادل|جمال|فاطمة|مريم|سارة|"
    "نورة|نادية|ليلى|سلمى|هند|رنا|ريم|أمل|منال|هدى|ياسمين|عائشة|خديجة|زينب|سميرة"
)
_AR_GIVEN_NAMES = frozenset(_AR_GIVEN_STR.split("|"))
_AR_PART_STR = "عبد|بن|ابن|أبو|أم"
_AR_PARTICLES = frozenset(_AR_PART_STR.split("|"))
_AR_NON_NAMES = frozenset(
    "فريق قسم شركة مؤسسة إدارة وزارة هيئة بنك جامعة مستشفى مدينة دولة مملكة جمهورية "
    "حكومة مجلس لجنة مكتب مركز نظام خدمة منصة تقرير ملف سجل خبر "
    "غير لا مجهول فارغ متوفر متاح موجود محدد معروف ينطبق يوجد بلا بدون قريبا قريباً "
    "تحديده تحديدها مسجل مذكور وارد مفقود محذوف ملغي مجهولة متوفرة متاحة "
    "مؤقت افتراضي تجريبي اختبار مستخدم عميل زائر ضيف مدير مشرف".split()
)
_AR_LABELS = "الاسم|المسؤول|المراجع|المؤلف|المرسل|المستلم|مقدم الطلب"
_AR_TITLES = "السيد|السيدة|الأستاذ|الأستاذة|الدكتور|الدكتورة|المهندس|المهندسة|الشيخ"
_AR_VERBS_STR = (
    "راجعت|راجع|وافقت|وافق|اعتمدت|اعتمد|أرسلت|أرسل|كتبت|كتب|قالت|قال|أكدت|أكد|طلبت|طلب|"
    "أغلقت|أغلق|فتحت|فتح|أصلحت|أصلح|حدثت|حدث|أنشأت|أنشأ|حذفت|حذف|أضافت|أضاف|وقّعت|وقّع|"
    "وقعت|وقع|قدمت|قدم|نشرت|نشر|فحصت|فحص|حلّ|حلت|حل|سلّم|سلمت|سلم|أبلغت|أبلغ|ردّ|ردت|رد|دققت|دقق"
)
_AR_STOP_STR = (
    _AR_VERBS_STR
    + "|في|من|إلى|على|عن|مع|أن|إن|قد|تم|قام|هو|هي|هذا|هذه|التي|الذي|و|أو|ثم|لكن|كما|حيث|بعد|قبل|خلال|عند|حتى"
    + "|لم|لن|ليس|ليست|يتم|تتم|يوجد|توجد|يذكر|تذكر"
)
_CYR_NON_NAMES = frozenset(
    "команда группа отдел служба министерство правительство департамент управление агентство "
    "институт университет компания корпорация банк фонд совет комитет комиссия партия федерация "
    "республика область край город улица проспект площадь метро вокзал аэропорт москва санкт "
    "яндекс сбербанк газпром ростелеком российская государственный центральный верховный новости "
    "газета журнал система платформа сервис проект вчера сегодня утром позже затем также однако после перед".split()
)
_CYR_LABELS = "Имя|ФИО|Ф\\.И\\.О\\.|Контакт|Автор|Ответственный|Исполнитель|Заявитель|Получатель|Отправитель|Рецензент"
_CYR_TITLES = r"г-н|г-жа|гр-н|гр-ка|д-р|проф\."
_CYR_VERBS = (
    "проверил|одобрил|утвердил|подтвердил|отправил|прислал|ответил|написал|сообщил|подписал|"
    "исправил|закрыл|открыл|создал|обновил|удалил|добавил|развернул|опубликовал|запросил|"
    "передал|назначил|просмотрел|проанализировал|подготовил|завершил|выполнил|решил|"
    "сказал|спросил|попросил|согласовал|отклонил|объединил|слил"
)
_EL_NON_NAMES = frozenset(
    "ομάδα τμήμα εταιρεία τράπεζα υπουργείο κυβέρνηση δημοκρατία πανεπιστήμιο νοσοκομείο "
    "δήμος περιφέρεια αθήνα θεσσαλονίκη ελλάδα κύπρος ελληνική ευρωπαϊκή ένωση σύστημα υπηρεσία πλατφόρμα έργο δελτίο ειδήσεις".split()
)
_EL_LABELS = "Όνομα|Ονοματεπώνυμο|Υπεύθυνος|Συντάκτης|Αποστολέας|Παραλήπτης|Επαφή"
_EL_TITLES = r"κ\.|κα\.|Δρ\.|Καθ\."
_EL_VERBS = (
    "ενέκρινε|έλεγξε|επιβεβαίωσε|υπέβαλε|έστειλε|απάντησε|έγραψε|ανέφερε|διόρθωσε|"
    "έκλεισε|άνοιξε|δημιούργησε|ενημέρωσε|υπέγραψε|επέλυσε|ολοκλήρωσε|ζήτησε|δημοσίευσε"
)

_NON_LATIN = re.compile(
    r"[\u0370-\u04ff\u0600-\u06ff\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]"
)
_H, _JK, _G = r"\u4e00-\u9fff", r"\u3005\u4e00-\u9fff", r"\uac00-\ud7af"
_CJK_HON_SFX = rf"(?:(?<![仕模態紋])様|さん|氏|殿)(?=$|[\s、。，．！？,.!?）)」]|{_JA_PART})|先生|女士|小姐"
_CYR_W = r"[А-ЯЁІЇЄҐ][а-яёіїєґ]{1,24}(?:-[А-ЯЁІЇЄҐ][а-яёіїєґ]{1,24})?"
_CYR_PAT = r"[А-ЯЁІЇЄҐ][а-яёіїєґ]{2,20}(?:[оеь]вич[ауе]?|[оеь]вичем|[оеь]вн[аыеу]|[оеь]вной|иничн[аыеу]|ичн[аыеу])"
_EL_W = r"[Α-ΩΆΈΉΊΌΎΏ][α-ωάέήίόύώΐΰϊϋς]{1,24}(?:-[Α-ΩΆΈΉΊΌΎΏ][α-ωάέήίόύώΐΰϊϋς]{1,24})?"
_AR_W = r"[\u0621-\u064a\u064b-\u0652\u0671]{2,20}"
_AR_TOK = rf"(?!(?:{_AR_STOP_STR})(?![\u0621-\u064a])){_AR_W}"
_AR_TAIL = rf"(?:[ \t]+(?:{_AR_PART_STR})[ \t]+{_AR_TOK}(?:[ \t]+{_AR_TOK})?|(?:[ \t]+{_AR_TOK}){{1,2}})"
_AR_WORD_RE = re.compile(_AR_W)
_CJK_BARE = re.compile(
    rf"^[{_JK}]{{2,5}}$|^[{_JK}]{{1,3}}[ \t\u3000][{_JK}\u3040-\u30ff]{{1,4}}$"
)
_KO_BARE = re.compile(rf"^[{_G}]{{3,4}}$|^[{_G}][ \t][{_G}]{{2}}$")


def _cased_pats(w: str, lb: str, tt: str, vb: str, fl: str = "") -> tuple[str, ...]:
    return (
        rf"(?i:{lb})[ \t]*:[ \t]*({w}(?:[ \t]+{w}){{1,2}})",
        rf"(?<![\w])(?{fl}:{tt})[ \t]+({w}(?:[ \t]+{w}){{0,2}})",
        rf"(?<![\w])({w}[ \t]+{w})[ \t]+(?:{vb})(?![\w])",
    )


def _is_cjk_name(name: str, req_sur: bool = False) -> bool:
    if name in _ZH_NON_NAMES or name in _JA_NON_NAMES or name.endswith(_CJK_ORG_SUFFIX):
        return False
    if _ZH_WEEKDAY.fullmatch(name):
        return False
    if "的" in name or (name[-1] == "刚" and name[:-1] in _ZH_NON_NAMES):
        return False
    s = name.replace(" ", "").replace("\u3000", "")
    return not req_sur or (
        (2 <= len(s) <= 3 and s[0] in _ZH_SURNAMES)
        or (3 <= len(s) <= 4 and s[:2] in _ZH_COMPOUND_SURNAMES)
        or (3 <= len(s) <= 5 and (s[:2] in _JA_SURNAMES or s[:3] in _JA_SURNAMES))
    )


def _bare_non_latin_name(stripped: str) -> bool:
    if _NON_LATIN.search(stripped) is None:
        return False
    if _CJK_BARE.match(stripped):
        return _is_cjk_name(stripped, req_sur=True)
    if _KO_BARE.match(stripped):
        s = stripped.replace(" ", "")
        return s not in _KO_NON_NAMES and (
            (len(s) == 3 and s[0] in _KO_SURNAMES)
            or (len(s) == 4 and s[:2] in _KO_COMPOUND_SURNAMES)
        )
    t = stripped.split()
    return (
        2 <= len(t) <= 4
        and all(_AR_WORD_RE.fullmatch(x) for x in t)
        and not any(x in _AR_NON_NAMES for x in t)
        and (t[0] in _AR_GIVEN_NAMES or any(x in _AR_PARTICLES for x in t))
    )


_NL_RULES = [
    (re.compile(g), [re.compile(p) for p in pats], ok)
    for g, pats, ok in (
        (
            r"[\u3040-\u30ff\u3400-\u9fff]",
            (
                rf"(?:{_CJK_LABELS})[ \t]*[：:][ \t]*([{_JK}]{{1,3}}[ \t\u3000](?:(?!{_CJK_HON_SFX})[{_JK}\u3040-\u30ff]){{1,4}}|[{_JK}]{{2,5}}?)(?=$|[^{_JK}\u30a0-\u30ff]|{_CJK_HON_SFX})",
                rf"(?<![{_JK}])(?!(?:{_ZH_BAD_PRE}))([{_JK}]{{1,3}}[ \t\u3000][{_JK}\u3040-\u30ff]{{1,4}}|[{_JK}]{{2,5}}|[{_ZH_SUR_STR}](?=先生|女士|小姐))(?:{_CJK_HON_SFX})",
                rf"(?:尊敬的|请通知|通知|联系|感谢|关于|请问|请找|请向|请给)(?!(?:{_ZH_BAD_PRE}))([{_H}]{{2,4}}|[{_ZH_SUR_STR}])(?:先生|女士|小姐)",
                rf"(?:^|[^{_H}]|{_ZH_PRE})((?:[{_ZH_SUR_STR}][{_H}]{{1,2}}?|(?:{_ZH_CSUR})[{_H}]{{1,2}}?)(?<![的了在是有和与对向给已将曾正未不可]))(?=(?:已|已经|刚刚)?(?:{_ZH_VERBS}))",
                rf"(?:^|[^{_JK}])((?:{_JA_SUR_STR})[{_JK}]{{1,2}})(?:が|は)[^。！？\n]{{0,24}}(?:{_JA_VERBS})(?!され)",
            ),
            _is_cjk_name,
        ),
        (
            r"[\uac00-\ud7af]",
            (
                rf"(?:{_KO_LABELS})[ \t]*[：:][ \t]*([{_G}]{{2,4}}(?:[ \t][{_G}]{{1,2}})?)(?![{_G}])",
                rf"(?<![{_G}])([{_G}]{{2,4}})(?:[ \t]*님|[ \t]+씨|[ \t]*(?:선생님|교수님|박사님))(?=$|[\s,.!?;:)]|{_KO_PART})",
                rf"(?<![{_G}])((?:[{_KO_SUR_STR}][{_G}]{{2}}|(?:{_KO_CSUR})[{_G}]{{2}}))(?:이|가|은|는|께서)\s+[^.!?\n]{{0,30}}(?:{_KO_VERBS})(?!되었|됐|됩|되)",
            ),
            lambda n: (
                n.replace(" ", "") not in _KO_NON_NAMES
                and not n.endswith(_KO_ORG_SUFFIX)
            ),
        ),
        (
            r"[\u0400-\u04ff]",
            (
                *_cased_pats(
                    _CYR_W, _CYR_LABELS, _CYR_TITLES, f"(?:{_CYR_VERBS})а?", "i"
                ),
                rf"(?<![\w])({_CYR_W}[ \t]+{_CYR_PAT}(?:[ \t]+{_CYR_W})?|{_CYR_W}[ \t]+{_CYR_W}[ \t]+{_CYR_PAT}(?![ \t]+{_CYR_W}))(?![\w])",
            ),
            lambda n: not any(w.lower() in _CYR_NON_NAMES for w in n.split()),
        ),
        (
            r"[\u0370-\u03ff]",
            _cased_pats(_EL_W, _EL_LABELS, _EL_TITLES, _EL_VERBS),
            lambda n: not any(w.lower() in _EL_NON_NAMES for w in n.split()),
        ),
        (
            r"[\u0600-\u06ff]",
            (
                rf"(?:(?:{_AR_LABELS})[ \t]*[：:][ \t]*|(?:{_AR_TITLES})[ \t]+)({_AR_TOK}{_AR_TAIL})",
                rf"(?<![\u0621-\u064a])((?:{_AR_GIVEN_STR}){_AR_TAIL})[ \t]+(?:{_AR_VERBS_STR})(?![\u0621-\u064a])",
            ),
            lambda n: not any(w in _AR_NON_NAMES for w in n.split()),
        ),
    )
]


def _collect_non_latin(text: str, out: list[tuple]) -> None:
    for gate, pats, ok in _NL_RULES:
        if gate.search(text):
            for pat in pats:
                for m in pat.finditer(text):
                    if ok(m.group(1)):
                        out.append((m.start(1), m.end(1), "PERSON", 0.85, "names"))


def find(text: str, key: str | None):
    """Yield (start, end, type, confidence, detector) candidates."""
    out: list[tuple] = []
    _collect(text, text.lower(), text.isascii(), key, classify_key(key), out)
    yield from out
