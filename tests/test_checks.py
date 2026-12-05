from conftest import BASE, dn, domain_admins, group, hits, run, user

from ldap_lint.checks import CHECKS, SEVERITIES, sort_findings

# --- LL001 / LL002 stale and never used ----------------------------------------


def test_stale_user_flagged():
    assert hits(run([user("a", last=120)]), "LL001") == {"a": "medium"}


def test_recent_user_not_stale():
    assert hits(run([user("a", last=10)]), "LL001") == {}


def test_stale_boundary_is_exclusive():
    assert hits(run([user("a", last=90)]), "LL001") == {}
    assert hits(run([user("b", last=91)]), "LL001") == {"b": "medium"}


def test_stale_days_option():
    assert hits(run([user("a", last=40)], stale_days=30), "LL001") == {"a": "medium"}


def test_disabled_user_not_stale():
    assert hits(run([user("a", 0x202, last=400)]), "LL001") == {}


def test_stale_computer_is_low():
    assert hits(run([user("WS1$", 0x1000, last=200, computer=True)]), "LL001") == {"WS1$": "low"}


def test_stale_privileged_is_high():
    assert hits(run([user("a", last=200), domain_admins(dn("a"))]), "LL001") == {"a": "high"}


def test_never_logged_on_old_account():
    assert hits(run([user("a", last=None, created=200)]), "LL002") == {"a": "low"}


def test_never_logged_on_new_account_ignored():
    assert hits(run([user("a", last=None, created=10)]), "LL002") == {}


def test_never_logged_on_without_created_ignored():
    e = user("a", last=None)
    del e.attrs["whencreated"]
    assert hits(run([e]), "LL002") == {}


# --- LL003 / LL004 / LL005 password flags ---------------------------------------


def test_password_never_expires():
    assert hits(run([user("a", 0x10200)]), "LL003") == {"a": "low"}


def test_password_never_expires_privileged_medium():
    assert hits(run([user("a", 0x10200), domain_admins(dn("a"))]), "LL003") == {"a": "medium"}


def test_password_never_expires_not_on_computers():
    assert hits(run([user("WS$", 0x11000, computer=True)]), "LL003") == {}


def test_password_never_expires_clean():
    assert hits(run([user("a", 0x200)]), "LL003") == {}


def test_password_not_required():
    assert hits(run([user("a", 0x220)]), "LL004") == {"a": "medium"}


def test_password_not_required_privileged_high():
    assert hits(run([user("a", 0x220), domain_admins(dn("a"))]), "LL004") == {"a": "high"}


def test_password_not_required_disabled_ignored():
    assert hits(run([user("a", 0x222)]), "LL004") == {}


def test_reversible_encryption():
    assert hits(run([user("a", 0x280)]), "LL005") == {"a": "high"}


def test_reversible_encryption_clean():
    assert hits(run([user("a", 0x200)]), "LL005") == {}


# --- LL006 disabled privileged ---------------------------------------------------


def test_disabled_in_domain_admins():
    assert hits(run([user("a", 0x202), domain_admins(dn("a"))]), "LL006") == {"a": "medium"}


def test_disabled_nested_in_privileged():
    g = f"CN=G,OU=Groups,{BASE}"
    f = run([user("a", 0x202), group("G", [dn("a")]), group("Backup Operators", [g], sid="S-1-5-32-551")])
    assert hits(f, "LL006") == {"a": "medium"}


def test_disabled_not_privileged_ignored():
    assert hits(run([user("a", 0x202), group("Staff", [dn("a")])]), "LL006") == {}


def test_enabled_privileged_not_ll006():
    assert hits(run([user("a"), domain_admins(dn("a"))]), "LL006") == {}


# --- LL007 kerberoastable ----------------------------------------------------------


def test_user_with_spn():
    assert hits(run([user("svc", serviceprincipalname=["HTTP/web.corp.example"])]), "LL007") == {"svc": "medium"}


def test_privileged_user_with_spn_high():
    f = run([user("svc", serviceprincipalname=["HTTP/web"]), domain_admins(dn("svc"))])
    assert hits(f, "LL007") == {"svc": "high"}


def test_computer_with_spn_not_kerberoastable():
    assert hits(run([user("WS$", 0x1000, computer=True, serviceprincipalname=["HOST/ws"])]), "LL007") == {}


def test_krbtgt_spn_ignored():
    assert hits(run([user("krbtgt", 0x200, rid=502, serviceprincipalname=["kadmin/changepw"])]), "LL007") == {}


def test_disabled_user_with_spn_ignored():
    assert hits(run([user("svc", 0x202, serviceprincipalname=["HTTP/web"])]), "LL007") == {}


def test_user_without_spn_clean():
    assert hits(run([user("a")]), "LL007") == {}


# --- LL008 AS-REP ------------------------------------------------------------------


def test_asrep_roastable():
    assert hits(run([user("a", 0x400200)]), "LL008") == {"a": "high"}


def test_asrep_privileged_critical():
    assert hits(run([user("a", 0x400200), domain_admins(dn("a"))]), "LL008") == {"a": "critical"}


def test_asrep_clean():
    assert hits(run([user("a", 0x200)]), "LL008") == {}


# --- LL009 / LL010 delegation -----------------------------------------------------


def test_unconstrained_on_member_server():
    assert hits(run([user("APP$", 0x81000, computer=True)]), "LL009") == {"APP$": "high"}


def test_unconstrained_on_dc_ignored():
    assert hits(run([user("DC1$", 0x82000, computer=True)]), "LL009") == {}


def test_unconstrained_on_dc_by_primary_group_ignored():
    assert hits(run([user("DC1$", 0x81000, computer=True, primarygroupid="516")]), "LL009") == {}


def test_unconstrained_on_user_account():
    assert hits(run([user("svc", 0x80200)]), "LL009") == {"svc": "high"}


def test_constrained_delegation_info():
    f = run([user("svc", msds_allowedtodelegateto=["HTTP/b.corp.example"])])
    assert hits(f, "LL010") == {"svc": "info"}


def test_constrained_with_protocol_transition_noted():
    f = run([user("svc", 0x1000200, msds_allowedtodelegateto=["HTTP/b"])])
    assert "protocol transition" in next(x.evidence for x in f if x.id == "LL010")


def test_no_delegation_clean():
    f = run([user("a")])
    assert hits(f, "LL009") == {} and hits(f, "LL010") == {}


# --- LL011 adminCount orphans ---------------------------------------------------


def test_admincount_orphan_user():
    assert hits(run([user("a", admincount="1")]), "LL011") == {"a": "low"}


def test_admincount_in_protected_group_ok():
    assert hits(run([user("a", admincount="1"), domain_admins(dn("a"))]), "LL011") == {}


def test_admincount_nested_protected_ok():
    g = f"CN=G,OU=Groups,{BASE}"
    assert hits(run([user("a", admincount="1"), group("G", [dn("a")]), domain_admins(g)]), "LL011") == {}


def test_admincount_in_dc_group_ok():
    f = run([user("a", admincount="1"), group("Domain Controllers", [dn("a")], rid=516)])
    assert hits(f, "LL011") == {}


def test_admincount_orphan_group():
    assert hits(run([group("Old Admins", admincount="1")]), "LL011") == {"Old Admins": "low"}


def test_admincount_protected_group_itself_ok():
    assert hits(run([group("Domain Admins", rid=512, admincount="1")]), "LL011") == {}


def test_admincount_builtin_administrator_ok():
    assert hits(run([user("Administrator", rid=500, admincount="1")]), "LL011") == {}


def test_admincount_zero_ignored():
    assert hits(run([user("a", admincount="0")]), "LL011") == {}


# --- LL012 / LL016 nesting and primary group --------------------------------------


def test_nested_privilege_info():
    g = f"CN=G,OU=Groups,{BASE}"
    f = run([user("a"), group("G", [dn("a")]), domain_admins(g)])
    assert hits(f, "LL012") == {"a": "info"}
    assert "Domain Admins > G > a" in next(x.evidence for x in f if x.id == "LL012")


def test_direct_privilege_not_nested():
    assert hits(run([user("a"), domain_admins(dn("a"))]), "LL012") == {}


def test_primary_group_privileged():
    f = run([user("a", primarygroupid="512"), domain_admins()])
    assert hits(f, "LL016") == {"a": "high"}
    assert hits(f, "LL012") == {}


def test_primary_group_domain_users_clean():
    assert hits(run([user("a"), domain_admins()]), "LL016") == {}


# --- LL013 / LL014 password age --------------------------------------------------


def test_privileged_old_password():
    assert hits(run([user("a", pwd=500), domain_admins(dn("a"))]), "LL013") == {"a": "medium"}


def test_privileged_recent_password_ok():
    assert hits(run([user("a", pwd=100), domain_admins(dn("a"))]), "LL013") == {}


def test_unprivileged_old_password_ignored():
    assert hits(run([user("a", pwd=900)]), "LL013") == {}


def test_priv_pwd_days_option():
    assert hits(run([user("a", pwd=100), domain_admins(dn("a"))], priv_pwd_days=60), "LL013") == {"a": "medium"}


def test_privileged_pwd_never_set_skipped():
    assert hits(run([user("a", pwd=None), domain_admins(dn("a"))]), "LL013") == {}


def test_krbtgt_medium():
    assert hits(run([user("krbtgt", 0x202, rid=502, pwd=200)]), "LL014") == {"krbtgt": "medium"}


def test_krbtgt_high_past_double():
    assert hits(run([user("krbtgt", 0x202, rid=502, pwd=400)]), "LL014") == {"krbtgt": "high"}


def test_krbtgt_recent_ok():
    assert hits(run([user("krbtgt", 0x202, rid=502, pwd=30)]), "LL014") == {}


def test_krbtgt_not_reported_as_disabled_privileged_or_stale():
    f = run([user("krbtgt", 0x202, rid=502, pwd=30, last=None), domain_admins(dn("krbtgt"))])
    assert hits(f, "LL006") == {} and hits(f, "LL002") == {}


# --- LL015 cycles ------------------------------------------------------------------


def test_cycle_finding():
    a, b = f"CN=A,OU=Groups,{BASE}", f"CN=B,OU=Groups,{BASE}"
    f = run([group("A", [b]), group("B", [a])])
    assert len([x for x in f if x.id == "LL015"]) == 1
    assert "A > B > A" in next(x.evidence for x in f if x.id == "LL015")


def test_no_cycle_no_finding():
    b = f"CN=B,OU=Groups,{BASE}"
    assert not [x for x in run([group("A", [b]), group("B")]) if x.id == "LL015"]


# --- general -----------------------------------------------------------------------


def test_clean_account_no_findings():
    assert run([user("a"), group("Domain Users", rid=513)]) == []


def test_gmsa_skipped_by_password_and_roast_checks():
    from ldap_lint.ldif import Entry

    gmsa = user("gmsa1$", 0x11000, serviceprincipalname=["HOST/x"])
    gmsa.attrs["objectclass"] = ["top", "user", "computer", "msDS-GroupManagedServiceAccount"]
    assert isinstance(gmsa, Entry)
    assert run([gmsa]) == []


def test_findings_sorted_by_severity_then_id():
    f = run([user("a", 0x400200), user("b", 0x10200), user("c", last=200)])
    ranks = [SEVERITIES.index(x.severity) for x in f]
    assert ranks == sorted(ranks, reverse=True)
    assert sort_findings(list(reversed(f))) == f


def test_every_finding_has_fix_and_evidence():
    f = run([user("a", 0x4102A0, last=200, serviceprincipalname=["HTTP/x"]), domain_admins(dn("a"))])
    assert f and all(x.fix and x.evidence and x.dn for x in f)


def test_check_catalogue_unique_ids():
    assert len({c.id for c in CHECKS}) == len(CHECKS) == 16
    assert all(c.severity in SEVERITIES for c in CHECKS)
