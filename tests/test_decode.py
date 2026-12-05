import base64
from datetime import UTC, datetime, timedelta

import pytest

from ldap_lint.decode import (
    UAC_FLAGS,
    datetime_to_filetime,
    decode_uac,
    filetime_to_datetime,
    has_flag,
    is_builtin_sid,
    is_domain_sid,
    parse_generalized_time,
    sid_from_bytes,
    sid_rid,
    sid_to_bytes,
    to_generalized_time,
)

# --- userAccountControl ---------------------------------------------------


def test_uac_normal_user():
    assert decode_uac(512) == ["NORMAL_ACCOUNT"]


def test_uac_disabled_user_514():
    assert decode_uac(514) == ["ACCOUNTDISABLE", "NORMAL_ACCOUNT"]


def test_uac_domain_controller_default():
    assert decode_uac(0x82000) == ["SERVER_TRUST_ACCOUNT", "TRUSTED_FOR_DELEGATION"]


def test_uac_workstation_default():
    assert decode_uac(4096) == ["WORKSTATION_TRUST_ACCOUNT"]


def test_uac_password_never_expires_66048():
    assert decode_uac(66048) == ["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]


def test_uac_no_preauth_bit():
    assert "DONT_REQ_PREAUTH" in decode_uac(0x400200)
    assert UAC_FLAGS["DONT_REQ_PREAUTH"] == 4194304


def test_uac_trust_account_2080():
    assert decode_uac(0x820) == ["PASSWD_NOTREQD", "INTERDOMAIN_TRUST_ACCOUNT"]


def test_uac_unknown_bit_reported_as_hex():
    assert decode_uac(0x200 | 0x4) == ["NORMAL_ACCOUNT", "0x4"]


def test_uac_zero():
    assert decode_uac(0) == []


def test_uac_partial_secrets_rodc():
    assert "PARTIAL_SECRETS_ACCOUNT" in decode_uac(0x5001000)


def test_uac_flag_values_match_microsoft_table():
    assert UAC_FLAGS["PASSWD_NOTREQD"] == 0x20
    assert UAC_FLAGS["ENCRYPTED_TEXT_PWD_ALLOWED"] == 0x80
    assert UAC_FLAGS["DONT_EXPIRE_PASSWORD"] == 0x10000
    assert UAC_FLAGS["TRUSTED_FOR_DELEGATION"] == 0x80000
    assert UAC_FLAGS["TRUSTED_TO_AUTH_FOR_DELEGATION"] == 0x1000000


def test_has_flag_handles_none():
    assert has_flag(None, 2) is False
    assert has_flag(514, 2) is True


# --- FILETIME -------------------------------------------------------------


def test_filetime_hand_converted_2026_12_01():
    # 20788 days from 1970-01-01 to 2026-12-01 -> 1796083200 s; + 11644473600 s (1601 -> 1970) = 13440556800 s
    assert datetime_to_filetime(datetime(2026, 12, 1, tzinfo=UTC)) == 134405568000000000
    assert filetime_to_datetime(134405568000000000) == datetime(2026, 12, 1, tzinfo=UTC)


def test_filetime_unix_epoch():
    assert filetime_to_datetime(116444736000000000) == datetime(1970, 1, 1, tzinfo=UTC)


def test_filetime_zero_is_never():
    assert filetime_to_datetime(0) is None


def test_filetime_max_is_never():
    assert filetime_to_datetime(0x7FFFFFFFFFFFFFFF) is None


def test_filetime_negative_is_never():
    assert filetime_to_datetime(-1) is None


def test_filetime_accepts_string():
    assert filetime_to_datetime("116444736000000000").year == 1970


def test_filetime_sub_second_precision():
    dt = filetime_to_datetime(116444736000000000 + 15)  # 1.5 microseconds
    assert dt == datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=1)


@pytest.mark.parametrize("dt", [datetime(2001, 9, 9, 1, 46, 40, tzinfo=UTC), datetime(2024, 2, 29, 23, 59, 59, tzinfo=UTC)])
def test_filetime_roundtrip(dt):
    assert filetime_to_datetime(datetime_to_filetime(dt)) == dt


def test_filetime_naive_treated_as_utc():
    assert datetime_to_filetime(datetime(1970, 1, 1)) == 116444736000000000


# --- GeneralizedTime ------------------------------------------------------


def test_generalized_time_ad_style():
    assert parse_generalized_time("20240115103000.0Z") == datetime(2024, 1, 15, 10, 30, tzinfo=UTC)


def test_generalized_time_no_fraction():
    assert parse_generalized_time("20240115103000Z") == datetime(2024, 1, 15, 10, 30, tzinfo=UTC)


def test_generalized_time_offset_normalised_to_utc():
    assert parse_generalized_time("20240115103000+0200") == datetime(2024, 1, 15, 8, 30, tzinfo=UTC)


def test_generalized_time_negative_offset():
    assert parse_generalized_time("20240115233000-0130") == datetime(2024, 1, 16, 1, 0, tzinfo=UTC)


def test_generalized_time_fraction():
    assert parse_generalized_time("20240115103000.5Z").microsecond == 500000


def test_generalized_time_hour_only():
    assert parse_generalized_time("2024011510Z") == datetime(2024, 1, 15, 10, tzinfo=UTC)


def test_generalized_time_rejects_garbage():
    with pytest.raises(ValueError):
        parse_generalized_time("yesterday")


def test_generalized_time_roundtrip():
    dt = datetime(2026, 7, 4, 12, 0, 1, tzinfo=UTC)
    assert parse_generalized_time(to_generalized_time(dt)) == dt


# --- SIDs -----------------------------------------------------------------

HAND_SID = bytes.fromhex("010500000000000515000000c7353a428e6b748455a1aec600020000")


def test_sid_hand_decoded():
    # rev 1, 5 sub-authorities, authority 5, then 21, 1111111111 (0x423A35C7), 2222222222 (0x84746B8E),
    # 3333333333 (0xC6AEA155), 512 (0x200), each little-endian
    assert sid_from_bytes(HAND_SID) == "S-1-5-21-1111111111-2222222222-3333333333-512"


def test_sid_from_base64_like_ldif():
    b64 = base64.b64encode(HAND_SID).decode()
    assert sid_from_bytes(base64.b64decode(b64)).endswith("-512")


def test_sid_builtin_administrators():
    assert sid_from_bytes(bytes.fromhex("01020000000000052000000020020000")) == "S-1-5-32-544"


def test_sid_everyone():
    assert sid_from_bytes(bytes.fromhex("010100000000000100000000")) == "S-1-1-0"


def test_sid_roundtrip():
    s = "S-1-5-21-1111111111-2222222222-3333333333-1105"
    assert sid_from_bytes(sid_to_bytes(s)) == s


def test_sid_to_bytes_matches_hand_bytes():
    assert sid_to_bytes("S-1-5-21-1111111111-2222222222-3333333333-512") == HAND_SID


def test_sid_too_short():
    with pytest.raises(ValueError):
        sid_from_bytes(b"\x01\x01")


def test_sid_length_mismatch():
    with pytest.raises(ValueError):
        sid_from_bytes(HAND_SID[:-1])


def test_sid_to_bytes_rejects_text():
    with pytest.raises(ValueError):
        sid_to_bytes("not-a-sid")


def test_sid_rid_and_kinds():
    assert sid_rid("S-1-5-21-1-2-3-512") == 512
    assert sid_rid(None) is None
    assert is_domain_sid("S-1-5-21-1-2-3-512")
    assert not is_domain_sid("S-1-5-32-544")
    assert is_builtin_sid("S-1-5-32-544")
