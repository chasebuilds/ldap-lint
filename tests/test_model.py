from conftest import BASE, DOM, directory, dn, domain_admins, group, user

from ldap_lint.decode import sid_to_bytes
from ldap_lint.ldif import Entry
from ldap_lint.model import build_object, norm_dn


def test_norm_dn_case_and_spaces():
    assert norm_dn("CN=Alice Smith , OU=Staff,DC=Corp, DC=Example") == "cn=alice smith,ou=staff,dc=corp,dc=example"


def test_norm_dn_keeps_escaped_comma():
    assert norm_dn(r"CN=Smith\, Alice,DC=x") == r"cn=smith\, alice,dc=x"


def test_kind_detection():
    assert build_object(user("a")).kind == "user"
    assert build_object(user("WS1$", computer=True)).kind == "computer"
    assert build_object(group("G")).kind == "group"
    gmsa = Entry("CN=m,DC=x", {"objectclass": ["top", "user", "computer", "msDS-GroupManagedServiceAccount"]})
    assert build_object(gmsa).kind == "gmsa"


def test_binary_sid_decoded_on_object():
    o = build_object(user("a", rid=1500))
    assert o.sid == f"{DOM}-1500" and o.rid == 1500


def test_bad_sid_records_warning():
    o = build_object(Entry("CN=a,DC=x", {"objectclass": ["user"], "objectsid": [b"\x01\x05"]}))
    assert o.sid is None and o.warnings


def test_unreadable_filetime_warns():
    o = build_object(Entry("CN=a,DC=x", {"objectclass": ["user"], "lastlogontimestamp": ["soon"]}))
    assert o.last_logon is None and o.warnings


def test_dc_detection_by_uac_and_primary_group():
    assert build_object(user("DC1$", 0x82000, computer=True)).is_dc
    o = build_object(user("DC2$", 0x1000, computer=True, primarygroupid="516"))
    assert o.is_dc
    assert not build_object(user("APP$", 0x81000, computer=True)).is_dc


def test_krbtgt_detection():
    assert build_object(user("krbtgt", rid=502)).is_krbtgt
    assert build_object(user("krbtgt_12345")).is_krbtgt
    assert not build_object(user("krbtgtfan")).is_krbtgt


def test_privileged_group_matched_by_rid():
    d = directory([group("Renamed Admins", rid=512)])
    assert list(d.privileged.values()) == ["domain admins"]


def test_privileged_group_matched_by_builtin_sid():
    d = directory([group("Admins (localized)", sid="S-1-5-32-544")])
    assert list(d.privileged.values()) == ["administrators"]


def test_privileged_group_by_cn_when_no_sid():
    d = directory([group("Backup Operators", no_sid=True)])
    assert list(d.privileged.values()) == ["backup operators"]


def test_cn_ignored_when_sid_says_otherwise():
    d = directory([group("Domain Admins", rid=1234)])
    assert d.privileged == {}


def test_direct_membership():
    d = directory([user("a"), domain_admins(dn("a"))])
    da = next(iter(d.privileged))
    m = d.effective_members(da)[norm_dn(dn("a"))]
    assert m.path == ["Domain Admins", "a"] and not m.nested


def test_transitive_three_levels():
    g1, g2 = f"CN=G1,OU=Groups,{BASE}", f"CN=G2,OU=Groups,{BASE}"
    d = directory([user("a"), group("G2", [dn("a")]), group("G1", [g2]), domain_admins(g1)])
    m = d.privileged_memberships(norm_dn(dn("a")))[0]
    assert m.path == ["Domain Admins", "G1", "G2", "a"] and m.nested


def test_shortest_path_wins():
    g1 = f"CN=G1,OU=Groups,{BASE}"
    d = directory([user("a"), group("G1", [dn("a")]), domain_admins(g1, dn("a"))])
    m = d.privileged_memberships(norm_dn(dn("a")))[0]
    assert m.path == ["Domain Admins", "a"]


def test_cycle_detected_and_resolution_terminates():
    g1, g2, g3 = (f"CN=G{i},OU=Groups,{BASE}" for i in (1, 2, 3))
    d = directory([user("a"), group("G1", [g2]), group("G2", [g3]), group("G3", [g1, dn("a")]), domain_admins(g1)])
    assert len(d.cycles) == 1 and len(d.cycles[0]) == 3
    assert d.privileged_memberships(norm_dn(dn("a")))


def test_self_membership_cycle():
    g1 = f"CN=G1,OU=Groups,{BASE}"
    d = directory([group("G1", [g1])])
    assert d.cycles == [[norm_dn(g1)]]


def test_two_separate_cycles():
    a, b, c, e = (f"CN={n},OU=Groups,{BASE}" for n in "ABCE")
    d = directory([group("A", [b]), group("B", [a]), group("C", [e]), group("E", [c])])
    assert len(d.cycles) == 2


def test_member_of_backlink_used_when_member_missing():
    da_dn = f"CN=Domain Admins,CN=Users,{BASE}"
    d = directory([user("a", memberof=[da_dn]), domain_admins()])
    assert d.privileged_memberships(norm_dn(dn("a")))


def test_primary_group_membership_counted():
    d = directory([user("a", primarygroupid="512"), domain_admins()])
    m = d.privileged_memberships(norm_dn(dn("a")))[0]
    assert m.via_primary and m.path == ["Domain Admins", "(primaryGroupID 512)", "a"] and not m.nested


def test_primary_group_by_well_known_name_when_group_has_no_sid():
    d = directory([user("a", primarygroupid="512"), group("Domain Admins", no_sid=True, ou=f"CN=Users,{BASE}")])
    assert d.privileged_memberships(norm_dn(dn("a")))[0].via_primary


def test_primary_group_of_nested_group_is_transitive():
    g1 = f"CN=G1,OU=Groups,{BASE}"
    d = directory([user("a", primarygroupid="1777"), group("G1", rid=1777), domain_admins(g1)])
    m = d.privileged_memberships(norm_dn(dn("a")))[0]
    assert m.via_primary and m.nested


def test_domain_users_primary_group_not_privileged():
    d = directory([user("a"), group("Domain Users", rid=513), domain_admins()])
    assert not d.privileged_memberships(norm_dn(dn("a")))


def test_unresolved_member_dn_listed():
    d = directory([domain_admins("CN=ghost,OU=Gone,DC=corp,DC=example")])
    da = next(iter(d.privileged))
    assert "cn=ghost,ou=gone,dc=corp,dc=example" in d.effective_members(da)


def test_rid_500_is_privileged_without_groups():
    d = directory([user("Administrator", rid=500)])
    assert d.is_privileged(next(iter(d.objects.values())))


def test_duplicate_dn_warns():
    d = directory([user("a"), user("a")])
    assert d.warnings and len(d.objects) == 1


def test_case_insensitive_member_matching():
    d = directory([user("a"), domain_admins(dn("a").upper())])
    assert d.privileged_memberships(norm_dn(dn("a")))


def test_sid_bytes_helper_sanity():
    assert sid_to_bytes(f"{DOM}-512")[1] == 5
