"""Apply sensitive column context to Markdown, psql and MySQL pipe tables."""

from __future__ import annotations

import re

from . import credentials, person, pii
from ._keys import classify_key

PIPE = re.compile(r"\\[\\|]|(?P<separator>\|)")
DIVIDER = re.compile(r":?-+:?")
SQL_DIVIDER = re.compile(r"-+(?:\+-+)+|\+-+(?:\+-+)*\+")
HEADER_SPACES = re.compile(r"[ -]+")
_HEADER_FORMAT = re.compile(r"(?<!\w)[`*_]+|[`*_]+(?!\w)")


def _cells(
    line: str, *, borderless: bool = False, aligned: tuple[int, ...] = ()
) -> list[tuple[int, int]]:
    if aligned and all(line.startswith("|", i) for i in aligned):
        pipes = list(aligned)
    else:
        pipes = [m.start() for m in PIPE.finditer(line) if m.lastgroup]
    if not pipes:
        return []
    start = 0 if borderless else len(line) - len(line.lstrip())
    end = len(line.rstrip("\r\n")) if borderless else len(line.rstrip())
    if borderless or pipes[0] != start:
        pipes.insert(0, start - 1)
    if borderless or pipes[-1] != end - 1:
        pipes.append(end)
    return [(left + 1, right) for left, right in zip(pipes, pipes[1:])]


def find(text: str, _key: str | None):
    """Yield additional spans using the detector for each labeled column."""
    headers = []
    columns = []
    borderless = False
    aligned = ()
    offset = 0
    for line in text.splitlines(keepends=True):
        if headers and not columns and SQL_DIVIDER.fullmatch(line.strip()):
            borderless = not line.lstrip().startswith("+")
            aligned = tuple(i for i, char in enumerate(line) if char == "+")
            line = line.replace("+", "|")
        cells = _cells(line, borderless=borderless, aligned=aligned)
        if not cells:
            aligned = ()
            headers = []
            columns = []
            borderless = False
        elif columns:
            for (start, end), (key, detector) in zip(cells, columns):
                value = line[start:end]
                if detector and not credentials.BRACKET_PLACEHOLDER.fullmatch(
                    value.strip()
                ):
                    for a, b, kind, confidence, source in detector(value, key):
                        yield (
                            offset + start + a,
                            offset + start + b,
                            kind,
                            confidence,
                            source,
                        )
        elif len(headers) == len(cells) and all(
            DIVIDER.fullmatch(line[start:end].strip()) for start, end in cells
        ):
            for key in headers:
                ki = classify_key(key)
                if ki.is_secret:
                    detector = credentials.find
                elif ki.is_name:
                    detector = person.find
                elif ki.is_phone or ki.is_ssn or ki.is_card:
                    detector = pii.find
                else:
                    detector = None
                columns.append((key, detector))
        else:
            aligned = ()
            borderless = False
            headers = [
                HEADER_SPACES.sub(
                    "_", _HEADER_FORMAT.sub("", line[start:end].strip()).strip()
                )
                for start, end in cells
            ]
        offset += len(line)
