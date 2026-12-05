from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ldap_lint.checks import Config, run_checks
from ldap_lint.decode import datetime_to_filetime, sid_to_bytes, to_generalized_time
from ldap_lint.ldif import Entry
from ldap_lint.model import Directory, build_object

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo"
BASE = "DC=corp,DC=example"
DOM = "S-1-5-21-1111111111-2222222222-3333333333"
AS_OF = datetime(2026, 12, 1, tzinfo=UTC)
_rids = itertools.count(3000)


def ago(days: int) -> datetime:
    return AS_OF - timedelta(days=days)


def ft(days: int) -> str:
    return str(datetime_to_filetime(ago(days)))


def user(sam: str, uac: int = 0x200, *, last: int | None = 5, created: int = 400, pwd: int | None = 30, rid: int | None = None,
         computer: bool = False, ou: str = f"OU=Staff,{BASE}", **extra) -> Entry:
    classes = ["top", "person", "user"] + (["computer"] if computer else [])
    attrs: dict[str, list] = {
        "objectclass": classes,
        "samaccountname": [sam],
        "useraccountcontrol": [str(uac)],
        "objectsid": [sid_to_bytes(f"{DOM}-{rid or next(_rids)}")],
        "whencreated": [to_generalized_time(ago(created))],
        "primarygroupid": ["515" if computer else "513"],
    }
    if last is not None:
        attrs["lastlogontimestamp"] = [ft(last)]
    if pwd is not None:
        attrs["pwdlastset"] = [ft(pwd)]
    for k, v in extra.items():
        attrs[k.lower().replace("_", "-")] = v if isinstance(v, list) else [v]
    return Entry(dn=f"CN={sam},{ou}", attrs=attrs)


def group(cn: str, members: list[str] = (), *, rid: int | None = None, sid: str | None = None, ou: str = f"OU=Groups,{BASE}",
          no_sid: bool = False, **extra) -> Entry:
    attrs: dict[str, list] = {"objectclass": ["top", "group"], "cn": [cn], "samaccountname": [cn], "member": list(members)}
    if not no_sid:
        attrs["objectsid"] = [sid_to_bytes(sid or f"{DOM}-{rid or next(_rids)}")]
    for k, v in extra.items():
        attrs[k.lower()] = v if isinstance(v, list) else [v]
    return Entry(dn=f"CN={cn},{ou}", attrs=attrs)


def dn(sam: str, ou: str = f"OU=Staff,{BASE}") -> str:
    return f"CN={sam},{ou}"


def directory(entries: list[Entry]) -> Directory:
    return Directory([build_object(e) for e in entries])


def run(entries: list[Entry], **cfg):
    return run_checks(directory(entries), Config(as_of=AS_OF, **cfg))


def hits(findings, check_id: str) -> dict[str, str]:
    """sam -> severity for one check id."""
    return {f.sam: f.severity for f in findings if f.id == check_id}


def domain_admins(*members: str) -> Entry:
    return group("Domain Admins", list(members), rid=512, ou=f"CN=Users,{BASE}")


@pytest.fixture
def demo_files() -> list[str]:
    return [str(DEMO / "corp-example.ldf"), str(DEMO / "contractors.csv")]
