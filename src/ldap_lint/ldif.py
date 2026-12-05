"""From-scratch LDIF reader (RFC 2849 content records).

Handles folded lines, ``::`` base64 values, comments (including folded comments),
multi-valued attributes, attribute options (``member;range=0-1499``), the ``version``
line, ldapsearch trailers, and UTF-8 / UTF-16 input. Change records are skipped with a
warning. ``:<`` URL values are never fetched or opened.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field

# Attributes that hold binary data and must stay as bytes.
BINARY_ATTRS = frozenset({"objectsid", "objectguid", "sidhistory", "msds-generationid", "usercertificate", "thumbnailphoto"})
TRAILER_KEYS = frozenset({"search", "result", "ref", "text", "matcheddn"})


@dataclass
class Entry:
    dn: str
    attrs: dict[str, list[str | bytes]] = field(default_factory=dict)
    line: int = 0

    def first(self, name: str) -> str | bytes | None:
        values = self.attrs.get(name.lower())
        return values[0] if values else None

    def all(self, name: str) -> list[str | bytes]:
        return self.attrs.get(name.lower(), [])


@dataclass
class ParseResult:
    entries: list[Entry]
    warnings: list[str]


def decode_text(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if len(raw) >= 4 and raw[1] == 0 and raw[3] == 0 and raw[0] != 0:
        return raw.decode("utf-16-le")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _unfold(text: str) -> list[tuple[int, str]]:
    """Join continuation lines. Returns (line_number, logical_line) with blanks kept as ''."""
    out: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith(" ") and out and out[-1][1] != "":
            out[-1] = (out[-1][0], out[-1][1] + line[1:])
        elif line.strip() == "":
            out.append((number, ""))
        else:
            out.append((number, line))
    return out


def _split_records(lines: list[tuple[int, str]]) -> list[list[tuple[int, str]]]:
    records: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []
    for number, line in lines:
        if line == "":
            if current:
                records.append(current)
                current = []
            continue
        if line.startswith("#"):
            continue
        current.append((number, line))
    if current:
        records.append(current)
    return records


def _parse_line(line: str) -> tuple[str, str, str]:
    """Return (attribute, kind, payload) where kind is 'text', 'b64' or 'url'."""
    name, sep, rest = line.partition(":")
    if not sep or not name.strip():
        raise ValueError("missing attribute separator")
    if rest.startswith(":"):
        return name.strip(), "b64", rest[1:].strip()
    if rest.startswith("<"):
        return name.strip(), "url", rest[1:].strip()
    return name.strip(), "text", rest.lstrip(" ")


def _b64(payload: str) -> bytes:
    return base64.b64decode("".join(payload.split()), validate=True)


def parse_ldif(text: str, source: str = "<ldif>") -> ParseResult:
    entries: list[Entry] = []
    warnings: list[str] = []
    lines = _unfold(text)
    for record in _split_records(lines):
        first_no, first = record[0]
        if first.lower().startswith("version:") and len(record) == 1:
            continue
        if first.lower().startswith("version:"):
            record = record[1:]
            first_no, first = record[0]
        try:
            key, kind, payload = _parse_line(first)
        except ValueError:
            warnings.append(f"{source}:{first_no}: skipped record, unreadable first line")
            continue
        if key.lower() != "dn":
            if key.lower() not in TRAILER_KEYS:
                warnings.append(f"{source}:{first_no}: skipped record that does not start with dn:")
            continue
        try:
            dn = _b64(payload).decode("utf-8") if kind == "b64" else payload
        except (binascii.Error, UnicodeDecodeError):
            warnings.append(f"{source}:{first_no}: skipped record with invalid base64 dn")
            continue
        if any(line.lower().startswith("changetype:") for _, line in record[1:]):
            warnings.append(f"{source}:{first_no}: skipped change record for {dn}")
            continue
        entry = Entry(dn=dn, line=first_no)
        for number, line in record[1:]:
            if line == "-":
                continue
            try:
                name, kind, payload = _parse_line(line)
            except ValueError:
                warnings.append(f"{source}:{number}: ignored line without attribute separator")
                continue
            attr = name.split(";", 1)[0].lower()
            if kind == "url":
                warnings.append(f"{source}:{number}: did not follow URL value for {attr} (URL values are never fetched)")
                continue
            value: str | bytes
            if kind == "b64":
                try:
                    raw = _b64(payload)
                except binascii.Error:
                    warnings.append(f"{source}:{number}: ignored invalid base64 value for {attr}")
                    continue
                if attr in BINARY_ATTRS:
                    value = raw
                else:
                    try:
                        value = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        value = raw
            else:
                value = payload
            entry.attrs.setdefault(attr, []).append(value)
        entries.append(entry)
    return ParseResult(entries, warnings)


def read_ldif(path: str, display: str | None = None) -> ParseResult:
    with open(path, "rb") as fh:
        return parse_ldif(decode_text(fh.read()), display or path)
