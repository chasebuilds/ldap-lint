"""Hygiene checks. Each returns Finding objects; nothing here touches a live directory."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime

from .decode import (
    DONT_EXPIRE_PASSWORD,
    DONT_REQ_PREAUTH,
    ENCRYPTED_TEXT_PWD_ALLOWED,
    PASSWD_NOTREQD,
    TRUSTED_FOR_DELEGATION,
    TRUSTED_TO_AUTH_FOR_DELEGATION,
    has_flag,
)
from .model import PRIVILEGED_GROUPS, ADObject, Directory

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Finding:
    id: str
    check: str
    severity: str
    title: str
    dn: str
    sam: str
    kind: str
    evidence: str
    fix: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class Config:
    as_of: datetime
    stale_days: int = 90
    priv_pwd_days: int = 365
    krbtgt_days: int = 180


@dataclass(frozen=True)
class CheckInfo:
    id: str
    check: str
    title: str
    severity: str  # default; some checks raise it for privileged objects
    rationale: str


CHECKS: list[CheckInfo] = [
    CheckInfo("LL001", "stale-account", "Enabled account not used recently", "medium",
              "Unused enabled accounts are easy to take over unnoticed. Privileged ones are high, computers low."),
    CheckInfo("LL002", "never-logged-on", "Enabled account never logged on", "low",
              "Created more than N days ago and never used, often a leftover from provisioning."),
    CheckInfo("LL003", "password-never-expires", "Password set to never expire", "low",
              "DONT_EXPIRE_PASSWORD (0x10000) keeps one password forever. Medium on privileged accounts."),
    CheckInfo("LL004", "password-not-required", "Password not required", "medium",
              "PASSWD_NOTREQD (0x20) allows an empty password. High on privileged accounts."),
    CheckInfo("LL005", "reversible-encryption", "Password stored with reversible encryption", "high",
              "ENCRYPTED_TEXT_PWD_ALLOWED (0x80) stores the password in a recoverable form."),
    CheckInfo("LL006", "disabled-privileged", "Disabled account still in a privileged group", "medium",
              "Re-enabling the account restores admin rights instantly; membership should be removed."),
    CheckInfo("LL007", "kerberoastable", "User account with a service principal name", "medium",
              "Service tickets for user accounts can be cracked offline if the password is weak. High if privileged."),
    CheckInfo("LL008", "asrep-roastable", "Kerberos pre-authentication disabled", "high",
              "DONT_REQ_PREAUTH (0x400000) lets anyone request crackable material. Critical if privileged."),
    CheckInfo("LL009", "unconstrained-delegation", "Unconstrained delegation on a non-DC", "high",
              "TRUSTED_FOR_DELEGATION (0x80000) caches tickets of anyone who connects."),
    CheckInfo("LL010", "constrained-delegation", "Constrained delegation configured", "info",
              "msDS-AllowedToDelegateTo is listed for review; protocol transition is noted."),
    CheckInfo("LL011", "admincount-orphan", "adminCount=1 but not in any protected group", "low",
              "Leftover AdminSDHolder state blocks permission inheritance and hides past admin rights."),
    CheckInfo("LL012", "nested-privilege", "Privileged only through nested groups", "info",
              "Indirect membership is easy to miss in a members tab; the path is shown."),
    CheckInfo("LL013", "privileged-password-age", "Privileged account password is old", "medium",
              "Admin passwords older than the limit (default 365 days) should be rotated."),
    CheckInfo("LL014", "krbtgt-password-age", "krbtgt password is old", "medium",
              "An old krbtgt key widens the window for forged tickets. High past twice the limit."),
    CheckInfo("LL015", "group-cycle", "Group nesting cycle", "low",
              "Circular nesting confuses tooling and reviews; break the loop."),
    CheckInfo("LL016", "privileged-primary-group", "Privileged primaryGroupID", "high",
              "Membership through primaryGroupID does not appear in the group's member list."),
]
CHECK_BY_ID = {c.id: c for c in CHECKS}


def _days(as_of: datetime, when: datetime) -> int:
    return (as_of - when).days


def _date(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d") if dt else "never"


def _paths(memberships) -> str:
    return "; ".join(m.describe() for m in memberships)


class Runner:
    def __init__(self, directory: Directory, config: Config):
        self.d = directory
        self.cfg = config
        self._priv: dict[str, list] = {}

    def priv(self, obj: ADObject) -> list:
        if obj.ndn not in self._priv:
            self._priv[obj.ndn] = self.d.privileged_memberships(obj.ndn)
        return self._priv[obj.ndn]

    def is_priv(self, obj: ADObject) -> bool:
        return self.d.is_privileged(obj)

    def make(self, cid: str, obj: ADObject, evidence: str, fix: str, severity: str | None = None) -> Finding:
        info = CHECK_BY_ID[cid]
        return Finding(cid, info.check, severity or info.severity, info.title, obj.dn, obj.name, obj.kind, evidence, fix)

    def accounts(self) -> Iterator[ADObject]:
        for ndn in sorted(self.d.objects):
            obj = self.d.objects[ndn]
            if obj.is_account:
                yield obj

    # LL001 / LL002
    def stale(self) -> Iterator[Finding]:
        limit = self.cfg.stale_days
        for obj in self.accounts():
            if not obj.enabled or obj.is_krbtgt or obj.kind == "gmsa":
                continue
            priv = self.is_priv(obj)
            if obj.last_logon:
                age = _days(self.cfg.as_of, obj.last_logon)
                if age > limit:
                    sev = "high" if priv else "low" if obj.kind == "computer" else "medium"
                    yield self.make("LL001", obj,
                                    f"lastLogonTimestamp {_date(obj.last_logon)} ({age} days before {_date(self.cfg.as_of)}, limit {limit})",
                                    "Confirm with the owner, then disable the account and remove it after a holding period.", sev)
            elif obj.created and _days(self.cfg.as_of, obj.created) > limit:
                age = _days(self.cfg.as_of, obj.created)
                yield self.make("LL002", obj,
                                f"no lastLogonTimestamp; whenCreated {_date(obj.created)} ({age} days ago)",
                                "Disable unused accounts; provision accounts only when the person starts.",
                                "medium" if priv else None)

    # LL003 / LL004 / LL005
    def password_flags(self) -> Iterator[Finding]:
        for obj in self.accounts():
            if not obj.enabled or obj.uac is None:
                continue
            priv = self.is_priv(obj)
            if obj.kind == "user" and has_flag(obj.uac, DONT_EXPIRE_PASSWORD) and not obj.is_krbtgt:
                yield self.make("LL003", obj, f"userAccountControl {obj.uac} (0x{obj.uac:X}) has DONT_EXPIRE_PASSWORD",
                                "Clear the flag, or move service workloads to a gMSA so the password rotates automatically.",
                                "medium" if priv else None)
            if has_flag(obj.uac, PASSWD_NOTREQD):
                yield self.make("LL004", obj, f"userAccountControl {obj.uac} (0x{obj.uac:X}) has PASSWD_NOTREQD",
                                "Clear PASSWD_NOTREQD and set a strong password; check the account does not have an empty one.",
                                "high" if priv else None)
            if has_flag(obj.uac, ENCRYPTED_TEXT_PWD_ALLOWED):
                yield self.make("LL005", obj, f"userAccountControl {obj.uac} (0x{obj.uac:X}) has ENCRYPTED_TEXT_PWD_ALLOWED",
                                "Clear the flag, then reset the password so the reversible copy is discarded.")

    # LL006
    def disabled_privileged(self) -> Iterator[Finding]:
        for obj in self.accounts():
            if obj.enabled or obj.is_krbtgt:
                continue
            paths = self.priv(obj)
            if paths:
                yield self.make("LL006", obj, f"disabled, still in: {_paths(paths)}",
                                "Remove the account from privileged groups before or when disabling it.")

    # LL007 / LL008
    def roasting(self) -> Iterator[Finding]:
        for obj in self.accounts():
            if not obj.enabled or obj.kind != "user" or obj.is_krbtgt:
                continue
            priv = self.is_priv(obj)
            if obj.spns:
                pwd = f"; pwdLastSet {_date(obj.pwd_last_set)}"
                yield self.make("LL007", obj, f"servicePrincipalName: {', '.join(sorted(obj.spns))}{pwd}",
                                "Move the service to a gMSA, remove SPNs that are no longer used, or set a long random password and require AES.",
                                "high" if priv else None)
            if has_flag(obj.uac, DONT_REQ_PREAUTH):
                yield self.make("LL008", obj, f"userAccountControl {obj.uac} (0x{obj.uac:X}) has DONT_REQ_PREAUTH",
                                "Enable Kerberos pre-authentication (clear DONT_REQ_PREAUTH) and reset the password.",
                                "critical" if priv else None)

    # LL009 / LL010
    def delegation(self) -> Iterator[Finding]:
        for obj in self.accounts():
            if not obj.enabled or obj.is_dc:
                continue
            if has_flag(obj.uac, TRUSTED_FOR_DELEGATION):
                yield self.make("LL009", obj, f"userAccountControl {obj.uac} (0x{obj.uac:X}) has TRUSTED_FOR_DELEGATION; not a domain controller",
                                "Replace with constrained or resource-based constrained delegation; mark admin accounts 'sensitive and cannot be delegated'.")
            if obj.delegate_to:
                pt = " with protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION)" if has_flag(obj.uac, TRUSTED_TO_AUTH_FOR_DELEGATION) else ""
                yield self.make("LL010", obj, f"msDS-AllowedToDelegateTo{pt}: {', '.join(sorted(obj.delegate_to))}",
                                "Confirm each target service is still needed and limit the list to what the service uses.")

    # LL011
    def admincount_orphans(self) -> Iterator[Finding]:
        for ndn in sorted(self.d.objects):
            obj = self.d.objects[ndn]
            if obj.admin_count != 1 or obj.rid in (500, 502) or obj.is_krbtgt:
                continue
            if ndn in self.d.protected or self.d.protected_memberships(ndn):
                continue
            yield self.make("LL011", obj, "adminCount=1, not a member of any protected group (checked transitively)",
                            "Clear adminCount and re-enable permission inheritance on the object, then review its ACL.")

    # LL012 / LL016
    def nesting(self) -> Iterator[Finding]:
        for obj in self.accounts():
            if not obj.enabled:
                continue
            paths = self.priv(obj)
            if paths and all(m.nested for m in paths):
                yield self.make("LL012", obj, f"effective member via: {_paths(paths)}",
                                "Confirm the nested grant is intended; prefer direct, reviewed membership for tier 0 groups.")
            primary = [m for m in paths if m.via_primary]
            if primary:
                yield self.make("LL016", obj, f"primaryGroupID {obj.primary_group_id}: {_paths(primary)}",
                                "Set primaryGroupID back to Domain Users (513) and grant any needed rights through reviewed membership.")

    # LL013 / LL014
    def password_age(self) -> Iterator[Finding]:
        for obj in self.accounts():
            if obj.is_krbtgt:
                if obj.pwd_last_set:
                    age = _days(self.cfg.as_of, obj.pwd_last_set)
                    if age > self.cfg.krbtgt_days:
                        sev = "high" if age > 2 * self.cfg.krbtgt_days else "medium"
                        yield self.make("LL014", obj, f"pwdLastSet {_date(obj.pwd_last_set)} ({age} days, limit {self.cfg.krbtgt_days})",
                                        "Reset the krbtgt password twice, allowing replication between resets, following Microsoft's documented procedure.", sev)
                continue
            if not obj.enabled or obj.kind != "user" or not self.is_priv(obj):
                continue
            if obj.pwd_last_set is None:
                continue
            age = _days(self.cfg.as_of, obj.pwd_last_set)
            if age > self.cfg.priv_pwd_days:
                yield self.make("LL013", obj, f"pwdLastSet {_date(obj.pwd_last_set)} ({age} days, limit {self.cfg.priv_pwd_days})",
                                "Rotate the password now and put privileged accounts on a shorter rotation schedule.")

    # LL015
    def cycles(self) -> Iterator[Finding]:
        for loop in self.d.cycles:
            obj = self.d.objects[loop[0]]
            names = [self.d.display(n) for n in loop]
            yield self.make("LL015", obj, "cycle: " + " > ".join([*names, names[0]]),
                            "Remove one membership link so the groups no longer contain each other.")

    def all(self) -> list[Finding]:
        out: list[Finding] = []
        steps: list[Callable[[], Iterator[Finding]]] = [
            self.stale, self.password_flags, self.disabled_privileged, self.roasting, self.delegation,
            self.admincount_orphans, self.nesting, self.password_age, self.cycles,
        ]
        for step in steps:
            out.extend(step())
        return sort_findings(out)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEV_RANK[f.severity], f.id, f.sam.lower(), f.dn.lower()))


def run_checks(directory: Directory, config: Config) -> list[Finding]:
    return Runner(directory, config).all()


def privileged_group_names() -> list[str]:
    return [v[0] for v in PRIVILEGED_GROUPS.values()]
