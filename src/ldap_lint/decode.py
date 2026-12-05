"""Decoders for Active Directory value formats: userAccountControl, FILETIME, GeneralizedTime, SIDs."""

from __future__ import annotations

import re
import struct
from datetime import UTC, datetime, timedelta

# userAccountControl bits, names as listed by Microsoft Learn (KB 305144).
UAC_FLAGS: dict[str, int] = {
    "SCRIPT": 0x0001,
    "ACCOUNTDISABLE": 0x0002,
    "HOMEDIR_REQUIRED": 0x0008,
    "LOCKOUT": 0x0010,
    "PASSWD_NOTREQD": 0x0020,
    "PASSWD_CANT_CHANGE": 0x0040,
    "ENCRYPTED_TEXT_PWD_ALLOWED": 0x0080,
    "TEMP_DUPLICATE_ACCOUNT": 0x0100,
    "NORMAL_ACCOUNT": 0x0200,
    "INTERDOMAIN_TRUST_ACCOUNT": 0x0800,
    "WORKSTATION_TRUST_ACCOUNT": 0x1000,
    "SERVER_TRUST_ACCOUNT": 0x2000,
    "DONT_EXPIRE_PASSWORD": 0x10000,
    "MNS_LOGON_ACCOUNT": 0x20000,
    "SMARTCARD_REQUIRED": 0x40000,
    "TRUSTED_FOR_DELEGATION": 0x80000,
    "NOT_DELEGATED": 0x100000,
    "USE_DES_KEY_ONLY": 0x200000,
    "DONT_REQ_PREAUTH": 0x400000,
    "PASSWORD_EXPIRED": 0x800000,
    "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x1000000,
    "PARTIAL_SECRETS_ACCOUNT": 0x4000000,
}

ACCOUNTDISABLE = UAC_FLAGS["ACCOUNTDISABLE"]
PASSWD_NOTREQD = UAC_FLAGS["PASSWD_NOTREQD"]
ENCRYPTED_TEXT_PWD_ALLOWED = UAC_FLAGS["ENCRYPTED_TEXT_PWD_ALLOWED"]
WORKSTATION_TRUST_ACCOUNT = UAC_FLAGS["WORKSTATION_TRUST_ACCOUNT"]
SERVER_TRUST_ACCOUNT = UAC_FLAGS["SERVER_TRUST_ACCOUNT"]
DONT_EXPIRE_PASSWORD = UAC_FLAGS["DONT_EXPIRE_PASSWORD"]
TRUSTED_FOR_DELEGATION = UAC_FLAGS["TRUSTED_FOR_DELEGATION"]
DONT_REQ_PREAUTH = UAC_FLAGS["DONT_REQ_PREAUTH"]
TRUSTED_TO_AUTH_FOR_DELEGATION = UAC_FLAGS["TRUSTED_TO_AUTH_FOR_DELEGATION"]
PARTIAL_SECRETS_ACCOUNT = UAC_FLAGS["PARTIAL_SECRETS_ACCOUNT"]

# FILETIME counts 100 ns ticks since 1601-01-01 UTC.
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
FILETIME_NEVER = 0x7FFFFFFFFFFFFFFF


def decode_uac(value: int) -> list[str]:
    """Names of the flags set in a userAccountControl value, lowest bit first.

    Unknown bits are reported as hex so nothing is silently dropped.
    """
    names = [name for name, bit in UAC_FLAGS.items() if value & bit]
    known = 0
    for bit in UAC_FLAGS.values():
        known |= bit
    rest = value & ~known
    bit = 1
    while rest:
        if rest & bit:
            names.append(f"0x{bit:X}")
            rest &= ~bit
        bit <<= 1
    return names


def has_flag(value: int | None, bit: int) -> bool:
    return value is not None and bool(value & bit)


def filetime_to_datetime(value: int | str) -> datetime | None:
    """Convert a Windows FILETIME to an aware UTC datetime.

    0 and 0x7FFFFFFFFFFFFFFF mean "never" and return None.
    """
    ticks = int(value)
    if ticks <= 0 or ticks >= FILETIME_NEVER:
        return None
    return FILETIME_EPOCH + timedelta(microseconds=ticks // 10)


def datetime_to_filetime(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    delta = dt - FILETIME_EPOCH
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


_GT_RE = re.compile(
    r"^(\d{4})(\d{2})(\d{2})(\d{2})(?:(\d{2})(?:(\d{2}))?)?(?:[.,](\d+))?(Z|[+-]\d{2}(?:\d{2})?)?$"
)


def parse_generalized_time(text: str) -> datetime:
    """Parse LDAP GeneralizedTime such as ``20240115103000.0Z`` into aware UTC."""
    m = _GT_RE.match(text.strip())
    if not m:
        raise ValueError(f"not a GeneralizedTime value: {text!r}")
    year, month, day, hour, minute, second, frac, tz = m.groups()
    dt = datetime(int(year), int(month), int(day), int(hour), int(minute or 0), int(second or 0))
    if frac:
        dt += timedelta(microseconds=round(float("0." + frac) * 1_000_000))
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        offset = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5] or 0))
        dt -= sign * offset
    return dt.replace(tzinfo=UTC)


def to_generalized_time(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y%m%d%H%M%S.0Z")


def sid_from_bytes(raw: bytes) -> str:
    """Decode a binary SID (MS-DTYP 2.4.2.2) into its S-R-I-S... string form."""
    if len(raw) < 8:
        raise ValueError("SID too short")
    revision, count = raw[0], raw[1]
    if len(raw) != 8 + 4 * count:
        raise ValueError(f"SID length {len(raw)} does not match {count} sub-authorities")
    authority = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack(f"<{count}I", raw[8:])
    return "S-" + "-".join(str(p) for p in (revision, authority, *subs))


def sid_to_bytes(sid: str) -> bytes:
    parts = sid.strip().upper().split("-")
    if len(parts) < 3 or parts[0] != "S":
        raise ValueError(f"not a SID string: {sid!r}")
    revision, authority, *subs = (int(p) for p in parts[1:])
    return bytes([revision, len(subs)]) + authority.to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def sid_rid(sid: str | None) -> int | None:
    if not sid:
        return None
    try:
        return int(sid.rsplit("-", 1)[1])
    except (IndexError, ValueError):
        return None


def is_domain_sid(sid: str | None) -> bool:
    return bool(sid) and sid.upper().startswith("S-1-5-21-")


def is_builtin_sid(sid: str | None) -> bool:
    return bool(sid) and sid.upper().startswith("S-1-5-32-")
