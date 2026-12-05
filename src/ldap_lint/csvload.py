"""Read Get-ADUser / Get-ADGroup / Get-ADComputer ``Export-Csv`` files into LDIF-shaped entries.

PowerShell property names are mapped to LDAP attribute names, friendly booleans
(``PasswordNeverExpires``, ``TrustedForDelegation`` ...) are folded into userAccountControl
bits, and friendly dates (``LastLogonDate``, ``PasswordLastSet``) become FILETIME values,
so every check sees one shape regardless of input format.
"""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime

from .decode import (
    ACCOUNTDISABLE,
    DONT_EXPIRE_PASSWORD,
    DONT_REQ_PREAUTH,
    ENCRYPTED_TEXT_PWD_ALLOWED,
    PASSWD_NOTREQD,
    TRUSTED_FOR_DELEGATION,
    TRUSTED_TO_AUTH_FOR_DELEGATION,
    datetime_to_filetime,
    parse_generalized_time,
    to_generalized_time,
)
from .ldif import Entry, ParseResult, decode_text

# PowerShell property (lowercase) -> LDAP attribute (lowercase)
COLUMN_MAP = {
    "distinguishedname": "dn",
    "samaccountname": "samaccountname",
    "name": "cn",
    "cn": "cn",
    "objectclass": "objectclass",
    "objectsid": "objectsid",
    "sid": "objectsid",
    "useraccountcontrol": "useraccountcontrol",
    "lastlogontimestamp": "lastlogontimestamp",
    "pwdlastset": "pwdlastset",
    "whencreated": "whencreated",
    "created": "whencreated",
    "createtimestamp": "whencreated",
    "serviceprincipalname": "serviceprincipalname",
    "serviceprincipalnames": "serviceprincipalname",
    "memberof": "memberof",
    "member": "member",
    "members": "member",
    "admincount": "admincount",
    "primarygroupid": "primarygroupid",
    "msds-allowedtodelegateto": "msds-allowedtodelegateto",
    "description": "description",
}
FLAG_COLUMNS = {
    "passwordneverexpires": DONT_EXPIRE_PASSWORD,
    "passwordnotrequired": PASSWD_NOTREQD,
    "allowreversiblepasswordencryption": ENCRYPTED_TEXT_PWD_ALLOWED,
    "doesnotrequirepreauth": DONT_REQ_PREAUTH,
    "trustedfordelegation": TRUSTED_FOR_DELEGATION,
    "trustedtoauthfordelegation": TRUSTED_TO_AUTH_FOR_DELEGATION,
}
DATE_TO_FILETIME = {"lastlogondate": "lastlogontimestamp", "passwordlastset": "pwdlastset"}
MULTI = frozenset({"serviceprincipalname", "memberof", "member", "objectclass", "msds-allowedtodelegateto"})
COLLECTION_PLACEHOLDER = "Microsoft.ActiveDirectory.Management.ADPropertyValueCollection"

_DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y",
)


def parse_date(text: str) -> datetime:
    """Parse the date shapes PowerShell exports commonly produce. Naive values are taken as UTC."""
    s = text.strip()
    if (s.isdigit() and len(s) >= 14) or (s.endswith(("Z", "z")) and s[:8].isdigit()):
        return parse_generalized_time(s)
    iso = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        pass
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    raise ValueError(f"unrecognised date: {text!r}")


def _truthy(value: str) -> bool | None:
    v = value.strip().lower()
    if v in {"true", "1", "yes", "y"}:
        return True
    if v in {"false", "0", "no", "n"}:
        return False
    return None


def _split_multi(value: str) -> list[str]:
    parts = [p.strip() for p in value.replace("\r", "\n").replace(";", "\n").split("\n")]
    return [p for p in parts if p]


def parse_csv(text: str, source: str = "<csv>") -> ParseResult:
    lines = text.splitlines()
    if lines and lines[0].startswith("#TYPE"):
        lines = lines[1:]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    entries: list[Entry] = []
    warnings: list[str] = []
    headers = [h.strip().lower() for h in (reader.fieldnames or [])]
    if "distinguishedname" not in headers:
        warnings.append(f"{source}: no DistinguishedName column, file skipped")
        return ParseResult(entries, warnings)
    is_group_file = "groupscope" in headers or "groupcategory" in headers
    for rowno, row in enumerate(reader, 2):
        cells = {(k or "").strip().lower(): (v or "") for k, v in row.items()}
        dn = cells.get("distinguishedname", "").strip()
        if not dn:
            warnings.append(f"{source}:{rowno}: row without DistinguishedName skipped")
            continue
        entry = Entry(dn=dn, line=rowno)
        flags_on = 0
        flags_seen = False
        enabled: bool | None = None
        for col, raw in cells.items():
            value = raw.strip()
            if not value or col == "distinguishedname":
                continue
            if value == COLLECTION_PLACEHOLDER:
                warnings.append(f"{source}:{rowno}: column {col} holds a collection type name; export it with -join ';'")
                continue
            if col in FLAG_COLUMNS:
                truth = _truthy(value)
                if truth is not None:
                    flags_seen = True
                    if truth:
                        flags_on |= FLAG_COLUMNS[col]
                continue
            if col == "enabled":
                enabled = _truthy(value)
                continue
            if col in DATE_TO_FILETIME:
                try:
                    entry.attrs.setdefault(DATE_TO_FILETIME[col], [str(datetime_to_filetime(parse_date(value)))])
                except ValueError:
                    warnings.append(f"{source}:{rowno}: unreadable date in {col}")
                continue
            attr = COLUMN_MAP.get(col)
            if attr is None or attr == "dn":
                continue
            if attr == "whencreated":
                try:
                    value = to_generalized_time(parse_date(value))
                except ValueError:
                    warnings.append(f"{source}:{rowno}: unreadable date in {col}")
                    continue
            if attr in ("lastlogontimestamp", "pwdlastset") and not value.lstrip("-").isdigit():
                try:
                    value = str(datetime_to_filetime(parse_date(value)))
                except ValueError:
                    warnings.append(f"{source}:{rowno}: unreadable value in {col}")
                    continue
            values = _split_multi(value) if attr in MULTI else [value]
            # A raw column wins over a friendly one, so replace rather than append.
            entry.attrs[attr] = list(values)
        uac_text = entry.first("useraccountcontrol")
        if uac_text is None and (flags_seen or enabled is not None):
            uac = flags_on | (ACCOUNTDISABLE if enabled is False else 0)
            entry.attrs["useraccountcontrol"] = [str(uac | 0x200)]
        elif uac_text is not None and enabled is not None:
            uac = int(uac_text)
            uac = uac | ACCOUNTDISABLE if enabled is False else uac & ~ACCOUNTDISABLE
            entry.attrs["useraccountcontrol"] = [str(uac | flags_on)]
        if "objectclass" not in entry.attrs:
            sam = str(entry.first("samaccountname") or "")
            if is_group_file:
                entry.attrs["objectclass"] = ["top", "group"]
            elif sam.endswith("$"):
                entry.attrs["objectclass"] = ["top", "person", "user", "computer"]
            else:
                entry.attrs["objectclass"] = ["top", "person", "user"]
        entries.append(entry)
    return ParseResult(entries, warnings)


def read_csv(path: str, display: str | None = None) -> ParseResult:
    with open(path, "rb") as fh:
        return parse_csv(decode_text(fh.read()), display or path)
