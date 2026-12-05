from datetime import UTC, datetime

import pytest

from ldap_lint.csvload import parse_csv, parse_date
from ldap_lint.decode import filetime_to_datetime
from ldap_lint.model import build_object

HEAD = "DistinguishedName,SamAccountName,Enabled,LastLogonDate,PasswordNeverExpires,DoesNotRequirePreAuth,TrustedForDelegation\n"


def obj(text):
    res = parse_csv(text)
    assert res.entries, res.warnings
    return build_object(res.entries[0])


def test_type_header_skipped():
    o = obj("#TYPE Microsoft.ActiveDirectory.Management.ADUser\n" + HEAD + '"CN=a,DC=x",a,True,,False,False,False\n')
    assert o.sam == "a"


def test_friendly_flags_become_uac_bits():
    o = obj(HEAD + '"CN=a,DC=x",a,True,,True,True,True\n')
    assert o.uac == 0x200 | 0x10000 | 0x400000 | 0x80000


def test_enabled_false_sets_disable_bit():
    o = obj(HEAD + '"CN=a,DC=x",a,False,,False,False,False\n')
    assert not o.enabled


def test_last_logon_date_to_filetime():
    o = obj(HEAD + '"CN=a,DC=x",a,True,11/24/2026 4:10:00 PM,False,False,False\n')
    assert o.last_logon == datetime(2026, 11, 24, 16, 10, tzinfo=UTC)


def test_raw_uac_and_enabled_column_agree():
    o = obj('DistinguishedName,userAccountControl,Enabled\n"CN=a,DC=x",514,True\n')
    assert o.uac == 512 and o.enabled


def test_raw_filetime_column():
    o = obj('DistinguishedName,lastLogonTimestamp\n"CN=a,DC=x",134405568000000000\n')
    assert o.last_logon == datetime(2026, 12, 1, tzinfo=UTC)


def test_multi_valued_semicolon_join():
    o = obj('DistinguishedName,ServicePrincipalNames\n"CN=a,DC=x","HTTP/a.corp.example;HTTP/b.corp.example"\n')
    assert o.spns == ["HTTP/a.corp.example", "HTTP/b.corp.example"]


def test_member_of_dns_with_commas_newline_separated():
    o = obj('DistinguishedName,MemberOf\n"CN=a,DC=x","CN=g1,DC=x\nCN=g2,DC=x"\n')
    assert o.member_of == ["cn=g1,dc=x", "cn=g2,dc=x"]


def test_collection_placeholder_warns():
    res = parse_csv('DistinguishedName,MemberOf\n"CN=a,DC=x",Microsoft.ActiveDirectory.Management.ADPropertyValueCollection\n')
    assert any("-join" in w for w in res.warnings)
    assert "memberof" not in res.entries[0].attrs


def test_missing_dn_column_skips_file():
    res = parse_csv("SamAccountName\na\n")
    assert not res.entries and res.warnings


def test_group_file_detected():
    o = obj('DistinguishedName,Name,GroupScope,Members\n"CN=G,DC=x",G,Global,"CN=a,DC=x"\n')
    assert o.kind == "group" and o.members == ["cn=a,dc=x"]


def test_computer_inferred_from_dollar():
    o = obj('DistinguishedName,SamAccountName\n"CN=WS1,DC=x",WS1$\n')
    assert o.kind == "computer"


def test_sid_string_column():
    o = obj('DistinguishedName,SID\n"CN=a,DC=x",s-1-5-21-1-2-3-1105\n')
    assert o.sid == "S-1-5-21-1-2-3-1105" and o.rid == 1105


def test_created_column_to_when_created():
    o = obj('DistinguishedName,Created\n"CN=a,DC=x",2024-03-14T09:12:44Z\n')
    assert o.created == datetime(2024, 3, 14, 9, 12, 44, tzinfo=UTC)


def test_bad_date_warns():
    res = parse_csv('DistinguishedName,LastLogonDate\n"CN=a,DC=x",someday\n')
    assert any("unreadable date" in w for w in res.warnings)


def test_row_without_dn_skipped():
    res = parse_csv('DistinguishedName,SamAccountName\n,a\n"CN=b,DC=x",b\n')
    assert len(res.entries) == 1


@pytest.mark.parametrize("text,expected", [
    ("3/14/2024 9:12:44 AM", datetime(2024, 3, 14, 9, 12, 44, tzinfo=UTC)),
    ("2024-03-14 09:12:44", datetime(2024, 3, 14, 9, 12, 44, tzinfo=UTC)),
    ("20240314091244.0Z", datetime(2024, 3, 14, 9, 12, 44, tzinfo=UTC)),
    ("2024-03-14T10:12:44+01:00", datetime(2024, 3, 14, 9, 12, 44, tzinfo=UTC)),
    ("3/14/2024", datetime(2024, 3, 14, tzinfo=UTC)),
])
def test_parse_date_shapes(text, expected):
    assert parse_date(text) == expected


def test_password_last_set_friendly():
    o = obj('DistinguishedName,PasswordLastSet\n"CN=a,DC=x",1/1/2020 12:00:00 AM\n')
    assert o.pwd_last_set == datetime(2020, 1, 1, tzinfo=UTC)
    assert filetime_to_datetime(o.pwd_last_set_raw) == o.pwd_last_set
