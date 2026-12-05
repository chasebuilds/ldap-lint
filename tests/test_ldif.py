import base64

from ldap_lint.decode import sid_to_bytes
from ldap_lint.ldif import decode_text, parse_ldif, read_ldif


def one(text):
    res = parse_ldif(text)
    assert len(res.entries) == 1, res
    return res.entries[0]


def test_basic_record():
    e = one("dn: CN=a,DC=corp,DC=example\nobjectClass: user\nsAMAccountName: a\n")
    assert e.dn == "CN=a,DC=corp,DC=example"
    assert e.first("samaccountname") == "a"


def test_attribute_names_case_insensitive():
    e = one("dn: CN=a,DC=x\nSAMACCOUNTNAME: a\n")
    assert e.first("sAMAccountName") == "a"


def test_multi_valued_attribute_keeps_order():
    e = one("dn: CN=g,DC=x\nmember: CN=b,DC=x\nmember: CN=a,DC=x\nmember: CN=c,DC=x\n")
    assert e.all("member") == ["CN=b,DC=x", "CN=a,DC=x", "CN=c,DC=x"]


def test_continuation_line_joined_removing_one_space():
    e = one("dn: CN=a,DC=x\ndescription: hello wor\n ld and  more\n")
    assert e.first("description") == "hello world and  more"


def test_continuation_of_dn():
    e = one("dn: CN=a very long na\n me,DC=x\ncn: a\n")
    assert e.dn == "CN=a very long name,DC=x"


def test_multiple_continuations():
    e = one("dn: CN=a,DC=x\nmember: CN=one,\n OU=two,\n DC=x\n")
    assert e.first("member") == "CN=one,OU=two,DC=x"


def test_base64_text_value():
    v = base64.b64encode("Zoë Müller".encode()).decode()
    e = one(f"dn: CN=a,DC=x\ndisplayName:: {v}\n")
    assert e.first("displayname") == "Zoë Müller"


def test_base64_dn():
    v = base64.b64encode(b"CN=J\xc3\xb6rg,DC=x").decode()
    e = one(f"dn:: {v}\ncn: x\n")
    assert e.dn == "CN=Jörg,DC=x"


def test_base64_value_folded_across_lines():
    raw = base64.b64encode(sid_to_bytes("S-1-5-21-1111111111-2222222222-3333333333-512")).decode()
    e = one(f"dn: CN=a,DC=x\nobjectSid:: {raw[:10]}\n {raw[10:]}\n")
    assert isinstance(e.first("objectsid"), bytes)


def test_binary_attribute_stays_bytes():
    raw = base64.b64encode(b"\x01\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00").decode()
    e = one(f"dn: CN=a,DC=x\nobjectSid:: {raw}\n")
    assert e.first("objectsid") == b"\x01\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00"


def test_non_utf8_base64_kept_as_bytes():
    encoded = base64.b64encode(b"\xff\xfe\x00").decode()
    e = one(f"dn: CN=a,DC=x\nfoo:: {encoded}\n")
    assert e.first("foo") == b"\xff\xfe\x00"


def test_invalid_base64_warns_and_skips_value():
    res = parse_ldif("dn: CN=a,DC=x\nfoo:: !!!notbase64\ncn: a\n")
    assert res.entries[0].first("foo") is None
    assert any("invalid base64" in w for w in res.warnings)


def test_comments_ignored():
    e = one("# header\ndn: CN=a,DC=x\n# inside\ncn: a\n")
    assert e.first("cn") == "a"


def test_folded_comment_ignored():
    e = one("dn: CN=a,DC=x\n# a comment that\n  continues here\ncn: a\n")
    assert list(e.attrs) == ["cn"]


def test_version_line_skipped():
    res = parse_ldif("version: 1\n\ndn: CN=a,DC=x\ncn: a\n")
    assert len(res.entries) == 1 and not res.warnings


def test_version_line_directly_before_record():
    res = parse_ldif("version: 1\ndn: CN=a,DC=x\ncn: a\n")
    assert res.entries[0].dn == "CN=a,DC=x"


def test_multiple_records_and_extra_blank_lines():
    res = parse_ldif("dn: CN=a,DC=x\ncn: a\n\n\n\ndn: CN=b,DC=x\ncn: b\n")
    assert [e.dn for e in res.entries] == ["CN=a,DC=x", "CN=b,DC=x"]


def test_changetype_record_skipped_with_warning():
    res = parse_ldif("dn: CN=a,DC=x\nchangetype: modify\nreplace: cn\ncn: b\n-\n\ndn: CN=c,DC=x\ncn: c\n")
    assert [e.dn for e in res.entries] == ["CN=c,DC=x"]
    assert any("change record" in w for w in res.warnings)


def test_changetype_add_also_skipped():
    res = parse_ldif("dn: CN=a,DC=x\nchangetype: add\ncn: a\n")
    assert not res.entries and res.warnings


def test_url_value_never_fetched():
    res = parse_ldif("dn: CN=a,DC=x\njpegPhoto:< file:///etc/passwd\ncn: a\n")
    assert res.entries[0].first("jpegphoto") is None
    assert any("never fetched" in w for w in res.warnings)


def test_attribute_options_stripped_and_merged():
    e = one("dn: CN=g,DC=x\nmember;range=0-1: CN=a,DC=x\nmember;range=0-1: CN=b,DC=x\n")
    assert e.all("member") == ["CN=a,DC=x", "CN=b,DC=x"]


def test_value_leading_spaces_trimmed_after_colon():
    e = one("dn: CN=a,DC=x\ncn:    padded\n")
    assert e.first("cn") == "padded"


def test_empty_value():
    e = one("dn: CN=a,DC=x\ndescription:\n")
    assert e.first("description") == ""


def test_record_without_dn_warns():
    res = parse_ldif("cn: orphan\n\ndn: CN=a,DC=x\n")
    assert len(res.entries) == 1
    assert any("does not start with dn" in w for w in res.warnings)


def test_ldapsearch_trailer_silently_ignored():
    text = "# extended LDIF\n#\ndn: CN=a,DC=x\ncn: a\n\n# search result\nsearch: 2\nresult: 0 Success\n\n# numResponses: 2\n"
    res = parse_ldif(text)
    assert len(res.entries) == 1 and not res.warnings


def test_crlf_line_endings():
    e = one("dn: CN=a,DC=x\r\ncn: a\r\ndescription: long\r\n  text\r\n")
    assert e.first("description") == "long text"


def test_line_without_colon_warns():
    res = parse_ldif("dn: CN=a,DC=x\nthis line is junk\ncn: a\n")
    assert res.entries[0].first("cn") == "a"
    assert any("without attribute separator" in w for w in res.warnings)


def test_warning_includes_source_and_line():
    res = parse_ldif("dn: CN=a,DC=x\nchangetype: delete\n", source="x.ldf")
    assert res.warnings[0].startswith("x.ldf:1:")


def test_decode_utf16_with_bom():
    assert decode_text("dn: CN=a\n".encode("utf-16")) == "dn: CN=a\n"


def test_decode_utf16le_without_bom():
    assert decode_text("dn: CN=a\n".encode("utf-16-le")) == "dn: CN=a\n"


def test_decode_utf8_bom():
    assert decode_text(b"\xef\xbb\xbfdn: x") == "dn: x"


def test_decode_latin1_fallback():
    assert decode_text(b"cn: J\xf6rg") == "cn: Jörg"


def test_read_ldif_file(tmp_path):
    p = tmp_path / "x.ldf"
    p.write_bytes("dn: CN=a,DC=x\ncn: a\n".encode("utf-16"))
    assert read_ldif(str(p)).entries[0].first("cn") == "a"
