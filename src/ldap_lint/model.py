"""Directory model: typed objects built from parsed entries, plus transitive group resolution."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime

from .decode import (
    ACCOUNTDISABLE,
    PARTIAL_SECRETS_ACCOUNT,
    SERVER_TRUST_ACCOUNT,
    filetime_to_datetime,
    has_flag,
    is_builtin_sid,
    is_domain_sid,
    parse_generalized_time,
    sid_from_bytes,
    sid_rid,
)
from .ldif import Entry

# Privileged groups: key -> (display name, domain RID or None, builtin SID or None)
PRIVILEGED_GROUPS: dict[str, tuple[str, int | None, str | None]] = {
    "domain admins": ("Domain Admins", 512, None),
    "schema admins": ("Schema Admins", 518, None),
    "enterprise admins": ("Enterprise Admins", 519, None),
    "administrators": ("Administrators", None, "S-1-5-32-544"),
    "account operators": ("Account Operators", None, "S-1-5-32-548"),
    "server operators": ("Server Operators", None, "S-1-5-32-549"),
    "print operators": ("Print Operators", None, "S-1-5-32-550"),
    "backup operators": ("Backup Operators", None, "S-1-5-32-551"),
}
# Extra groups AdminSDHolder protects; used only for the adminCount orphan check.
EXTRA_PROTECTED: dict[str, tuple[str, int | None, str | None]] = {
    "domain controllers": ("Domain Controllers", 516, None),
    "read-only domain controllers": ("Read-only Domain Controllers", 521, None),
    "replicator": ("Replicator", None, "S-1-5-32-552"),
}
# Well-known domain group RIDs used to match primaryGroupID when a group has no objectSid.
WELL_KNOWN_RIDS = {"domain admins": 512, "domain users": 513, "domain guests": 514, "domain computers": 515,
                   "domain controllers": 516, "schema admins": 518, "enterprise admins": 519,
                   "read-only domain controllers": 521}
DC_PRIMARY_GROUPS = {516, 521}


def norm_dn(dn: str) -> str:
    """Case-fold a DN and trim spaces around RDN separators, honouring backslash escapes."""
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in dn:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == ",":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    out = []
    for rdn in parts:
        name, _, value = rdn.partition("=")
        out.append(f"{name.strip().lower()}={value.strip().lower()}")
    return ",".join(out)


def cn_of(dn: str) -> str:
    first = dn.split(",", 1)[0]
    return first.partition("=")[2].replace("\\", "").strip() or dn


def _text(value: str | bytes | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _int(value: str | bytes | None) -> int | None:
    t = _text(value)
    if t is None or not t.strip().lstrip("-").isdigit():
        return None
    return int(t.strip())


@dataclass
class ADObject:
    dn: str
    ndn: str
    kind: str  # user | computer | group | gmsa | other
    sam: str
    cn: str
    classes: list[str]
    uac: int | None
    sid: str | None
    members: list[str]  # normalized DNs from `member`
    member_of: list[str]  # normalized DNs from `memberOf`
    primary_group_id: int | None
    last_logon: datetime | None
    created: datetime | None
    pwd_last_set: datetime | None
    pwd_last_set_raw: int | None
    spns: list[str]
    admin_count: int | None
    delegate_to: list[str]
    source: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.sam or self.cn

    @property
    def enabled(self) -> bool:
        return not has_flag(self.uac, ACCOUNTDISABLE)

    @property
    def rid(self) -> int | None:
        return sid_rid(self.sid)

    @property
    def is_account(self) -> bool:
        return self.kind in ("user", "computer", "gmsa")

    @property
    def is_dc(self) -> bool:
        return (
            has_flag(self.uac, SERVER_TRUST_ACCOUNT)
            or has_flag(self.uac, PARTIAL_SECRETS_ACCOUNT)
            or self.primary_group_id in DC_PRIMARY_GROUPS
        )

    @property
    def is_krbtgt(self) -> bool:
        s = self.sam.lower()
        return self.kind == "user" and (self.rid == 502 or s == "krbtgt" or s.startswith("krbtgt_"))


def build_object(entry: Entry, source: str = "") -> ADObject:
    warnings: list[str] = []
    classes = [str(_text(c)).lower() for c in entry.all("objectclass")]
    if "msds-groupmanagedserviceaccount" in classes or "msds-managedserviceaccount" in classes:
        kind = "gmsa"
    elif "computer" in classes:
        kind = "computer"
    elif "group" in classes:
        kind = "group"
    elif "user" in classes or "person" in classes or "inetorgperson" in classes:
        kind = "user"
    else:
        kind = "other"
    sid = None
    raw_sid = entry.first("objectsid")
    if isinstance(raw_sid, bytes):
        try:
            sid = sid_from_bytes(raw_sid)
        except ValueError as exc:
            warnings.append(f"{entry.dn}: bad objectSid ({exc})")
    elif raw_sid:
        sid = raw_sid.strip().upper()

    def when(attr: str, filetime: bool) -> tuple[datetime | None, int | None]:
        raw = _text(entry.first(attr))
        if raw is None or not raw.strip():
            return None, None
        try:
            if filetime:
                n = int(raw.strip())
                return filetime_to_datetime(n), n
            return parse_generalized_time(raw), None
        except ValueError:
            warnings.append(f"{entry.dn}: unreadable {attr} value {raw!r}")
            return None, None

    last_logon, _ = when("lastlogontimestamp", True)
    created, _ = when("whencreated", False)
    pwd_last_set, pwd_raw = when("pwdlastset", True)
    sam = _text(entry.first("samaccountname")) or ""
    return ADObject(
        dn=entry.dn,
        ndn=norm_dn(entry.dn),
        kind=kind,
        sam=sam.strip(),
        cn=(_text(entry.first("cn")) or cn_of(entry.dn)).strip(),
        classes=classes,
        uac=_int(entry.first("useraccountcontrol")),
        sid=sid,
        members=[norm_dn(str(_text(v))) for v in entry.all("member")],
        member_of=[norm_dn(str(_text(v))) for v in entry.all("memberof")],
        primary_group_id=_int(entry.first("primarygroupid")),
        last_logon=last_logon,
        created=created,
        pwd_last_set=pwd_last_set,
        pwd_last_set_raw=pwd_raw,
        spns=[str(_text(v)) for v in entry.all("serviceprincipalname")],
        admin_count=_int(entry.first("admincount")),
        delegate_to=[str(_text(v)) for v in entry.all("msds-allowedtodelegateto")],
        source=source,
        warnings=warnings,
    )


@dataclass
class Membership:
    """One way an object reaches a group. ``path`` runs from the group down to the member."""

    group: str  # display name of the top group
    member_ndn: str
    path: list[str]  # display names: group, nested groups..., member
    via_primary: bool = False

    @property
    def nested(self) -> bool:
        return len(self.path) - (1 if self.via_primary else 0) > 2

    def describe(self) -> str:
        return " > ".join(self.path)


def _match_known(obj: ADObject, table: dict[str, tuple[str, int | None, str | None]]) -> str | None:
    """Return the table key for a group, by well-known SID first, CN second."""
    if obj.kind != "group":
        return None
    if obj.sid:
        for key, (_, rid, builtin) in table.items():
            if builtin and obj.sid.upper() == builtin:
                return key
            if rid is not None and is_domain_sid(obj.sid) and obj.rid == rid:
                return key
        if is_domain_sid(obj.sid) or is_builtin_sid(obj.sid):
            return None
    key = obj.cn.lower()
    return key if key in table else None


class Directory:
    def __init__(self, objects: list[ADObject]):
        self.objects: dict[str, ADObject] = {}
        self.warnings: list[str] = []
        for obj in objects:
            if obj.ndn in self.objects:
                self.warnings.append(f"duplicate DN {obj.dn}; later copy from {obj.source or 'input'} kept")
            self.objects[obj.ndn] = obj
        self.groups = {n: o for n, o in self.objects.items() if o.kind == "group"}
        # group ndn -> set of direct member ndns (member attribute unioned with memberOf back-links)
        self.direct: dict[str, set[str]] = {n: set(g.members) for n, g in self.groups.items()}
        for obj in self.objects.values():
            for parent in obj.member_of:
                self.direct.setdefault(parent, set()).add(obj.ndn)
        self.primary_members: dict[str, set[str]] = {}
        self.group_rid: dict[str, int] = {}
        for n, g in self.groups.items():
            if is_domain_sid(g.sid):
                self.group_rid[n] = g.rid
            elif not g.sid and g.cn.lower() in WELL_KNOWN_RIDS:
                self.group_rid[n] = WELL_KNOWN_RIDS[g.cn.lower()]
        rid_to_group: dict[int, str] = {}
        for n, rid in sorted(self.group_rid.items()):
            rid_to_group.setdefault(rid, n)
        for obj in self.objects.values():
            target = rid_to_group.get(obj.primary_group_id) if obj.primary_group_id is not None else None
            if target:
                self.primary_members.setdefault(target, set()).add(obj.ndn)
        self.privileged = {n: _match_known(g, PRIVILEGED_GROUPS) for n, g in self.groups.items()}
        self.privileged = {n: k for n, k in self.privileged.items() if k}
        extra = {n: _match_known(g, EXTRA_PROTECTED) for n, g in self.groups.items()}
        self.protected = dict(self.privileged) | {n: k for n, k in extra.items() if k}
        self.cycles = self._find_cycles()
        self._closure: dict[str, dict[str, Membership]] = {}

    def display(self, ndn: str) -> str:
        obj = self.objects.get(ndn)
        return obj.name if obj else cn_of(ndn)

    def group_display(self, ndn: str) -> str:
        key = self.protected.get(ndn)
        if key:
            return (PRIVILEGED_GROUPS | EXTRA_PROTECTED)[key][0]
        return self.display(ndn)

    def effective_members(self, group_ndn: str) -> dict[str, Membership]:
        """All objects that are members of a group, directly, nested, or by primaryGroupID.

        Breadth first, so each member gets its shortest path. Cycles are safe: a group is
        expanded at most once.
        """
        if group_ndn in self._closure:
            return self._closure[group_ndn]
        top = self.group_display(group_ndn)
        result: dict[str, Membership] = {}
        expanded = {group_ndn}
        queue: deque[tuple[str, list[str]]] = deque([(group_ndn, [top])])
        while queue:
            gndn, path = queue.popleft()
            for member in sorted(self.direct.get(gndn, ())):
                if member == group_ndn:
                    continue
                if member not in result:
                    result[member] = Membership(top, member, [*path, self.display(member)])
                obj = self.objects.get(member)
                if obj and obj.kind == "group" and member not in expanded:
                    expanded.add(member)
                    queue.append((member, [*path, self.display(member)]))
            for member in sorted(self.primary_members.get(gndn, ())):
                if member not in result:
                    label = f"(primaryGroupID {self.group_rid.get(gndn)})"
                    result[member] = Membership(top, member, [*path, label, self.display(member)], via_primary=True)
        self._closure[group_ndn] = result
        return result

    def memberships_of(self, ndn: str, groups: dict[str, str]) -> list[Membership]:
        out = []
        for gndn in sorted(groups):
            m = self.effective_members(gndn).get(ndn)
            if m:
                out.append(m)
        return out

    def privileged_memberships(self, ndn: str) -> list[Membership]:
        return self.memberships_of(ndn, self.privileged)

    def protected_memberships(self, ndn: str) -> list[Membership]:
        return self.memberships_of(ndn, self.protected)

    def is_privileged(self, obj: ADObject) -> bool:
        return (obj.rid == 500 and is_domain_sid(obj.sid)) or bool(self.privileged_memberships(obj.ndn))

    def _find_cycles(self) -> list[list[str]]:
        """Group nesting cycles as lists of group ndns, each reported once."""
        color: dict[str, int] = {}
        stack: list[str] = []
        seen: set[tuple[str, ...]] = set()
        cycles: list[list[str]] = []

        def visit(start: str) -> None:
            # iterative DFS to avoid recursion limits on deep nesting
            work = [(start, iter(sorted(m for m in self.direct.get(start, ()) if m in self.groups)))]
            color[start] = 1
            stack.append(start)
            while work:
                node, children = work[-1]
                child = next(children, None)
                if child is None:
                    work.pop()
                    stack.pop()
                    color[node] = 2
                    continue
                state = color.get(child, 0)
                if state == 0:
                    color[child] = 1
                    stack.append(child)
                    work.append((child, iter(sorted(m for m in self.direct.get(child, ()) if m in self.groups))))
                elif state == 1:
                    loop = stack[stack.index(child):]
                    pivot = loop.index(min(loop))
                    key = tuple(loop[pivot:] + loop[:pivot])
                    if key not in seen:
                        seen.add(key)
                        cycles.append(list(key))

        for g in sorted(self.groups):
            if color.get(g, 0) == 0:
                visit(g)
        return cycles
