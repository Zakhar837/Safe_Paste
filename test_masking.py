import re
from ipaddress import ip_address
from random import Random
from unittest.mock import patch

import pytest

import masking
from detector import Finding, find_sensitive, valid_card
from masking import fake_card, mask_text, normalize, only_digits


def test_digits():
    assert only_digits("+7 (123) 45-67") == "71234567"


def test_no_digits():
    assert only_digits("abc") == ""


def test_fake_card():
    card = fake_card("4242 4242 4242 4242", 1)
    assert len(only_digits(card)) == 16
    assert card.count(" ") == 3
    assert not valid_card(card)


def test_too_short_card():
    assert fake_card("123", 1) is None


def test_normalize_ip():
    assert normalize("IP", "2001:0db8::1") == "2001:db8::1"


def test_bad_ip():
    assert normalize("IP", "999.0.0.1") == "999.0.0.1"


def test_repeated_email():
    text = "a@ex.ru b@ex.ru a@ex.ru status=401"
    result = mask_text(text, find_sensitive(text))
    assert result.text == "[EMAIL_1] [EMAIL_2] [EMAIL_1] status=401"


def test_clean_text():
    assert mask_text("status=401", []).text == "status=401"


def test_fake_email():
    text = "a@ex.ru a@ex.ru"
    result = mask_text(text, find_sensitive(text), "synthetic")
    first, second = result.text.split()
    assert first == second
    assert first != "a@ex.ru"
    assert "@" in first


@pytest.mark.parametrize("address", ["192.0.2.8", "2001:db8::5"])
def test_fake_ip(address):
    result = mask_text(address, find_sensitive(address), "synthetic")
    assert result.text != address
    assert ip_address(result.text).version == ip_address(address).version


def test_wrong_mode():
    with pytest.raises(ValueError):
        mask_text("abc", [], "unknown")


def test_wrong_positions():
    with pytest.raises(ValueError):
        mask_text("abc", [Finding(0, 10, "TOKEN")])


def test_replace_digits():
    assert masking.replace_digits("(12) 34", "9876") == "(98) 76"
    with pytest.raises(ValueError):
        masking.replace_digits("12", "3")


@pytest.mark.parametrize(
    "value",
    [
        "+1 312 555 0199",
        "+7 (900) 888-77-66",
        "9001234567",
        "1234567",
    ],
)
def test_phone_format(value):
    phone = masking.fake_phone(value, Random(2))
    assert phone != value
    assert len(only_digits(phone)) in (10, 11)


def test_wrong_phone():
    with pytest.raises(ValueError):
        masking.fake_phone("123", Random(1))


def test_email_number():
    assert masking.fake_email(Random(1), 2).endswith("2@example.net")
    with pytest.raises(ValueError):
        masking.fake_email(Random(1), 0)


def test_base64():
    assert masking.token_part(b"hi") == "aGk"
    assert masking.token_part(b"") == ""
    with pytest.raises(TypeError):
        masking.token_part("hi")


def test_token():
    token = masking.fake_token("eyJabc.def.ghi", Random(1))
    assert token.startswith("eyJ")
    assert token.count(".") == 2
    assert "." not in masking.fake_token("abc", Random(1))
    with pytest.raises(ValueError):
        masking.fake_token("", Random(1))


def test_key():
    start = "-----BEGIN PRIVATE KEY-----\r\n"
    key = masking.fake_key(start + "demo", Random(2))
    assert key.startswith(start)
    assert key.endswith("-----END PRIVATE KEY-----")
    assert "demo" not in key
    assert masking.fake_key("без заголовка", Random(2)) is None


@pytest.mark.parametrize(
    "value",
    [
        "AA:BB:CC:11:22:33",
        "aa-bb-cc-11-22-33",
        "aabb.cc11.2233",
        "aabbcc112233",
    ],
)
def test_mac_format(value):
    mac = masking.fake_mac(value, Random(2))
    assert mac != value
    assert len(mac) == len(value)
    for symbol in ":-.":
        assert value.count(symbol) == mac.count(symbol)


def test_bad_addresses():
    with pytest.raises(ValueError):
        masking.fake_mac("aa:bb", Random(1))
    with pytest.raises(ValueError):
        masking.fake_ip("999.0.0.1", Random(1))


def test_synthetic_value():
    assert len(masking.synthetic_value("COOKIE", "sid", 1)) == 32
    assert masking.synthetic_value("UNKNOWN", "sid", 1) is None


def test_new_value():
    used = {"[EMAIL_1]"}
    label = masking.new_value("EMAIL", "x@ex.ru", "labels", {}, used)
    assert label == "[EMAIL_2]"
    with pytest.raises(ValueError):
        masking.new_value("EMAIL", "x@ex.ru", "other", {}, used)


def test_no_key_header():
    label = masking.new_value("PRIVATE_KEY", "abc", "synthetic", {}, set())
    assert label == "[PRIVATE_KEY_1]"


@pytest.mark.parametrize("mode", ["labels", "synthetic"])
def test_all_kinds(mode):
    text = (
        "a@ex.ru\nphone=+7 (900) 123-45-67\n192.0.2.1\n"
        "02:00:5e:10:00:01\ntoken=abc\nCookie: sid=xyz\n"
        "4242 4242 4242 4242\n"
        "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----\n"
    ) * 2
    found = find_sensitive(text)
    result = mask_text(text, found, mode)
    assert len(result.labels) == 16
    assert len(set(result.labels)) == 8
    assert result.labels[:8] == result.labels[8:]
    originals = {text[i.start:i.end] for i in found}
    assert originals.isdisjoint(result.labels)
    for label in result.labels:
        assert label in result.text
    if mode == "synthetic":
        assert "[" not in result.text


def test_different_phone_formats():
    text = "+7 (900) 123-45-67 и 8 900 123 45 67"
    assert (
        mask_text(text, find_sensitive(text)).text == "[PHONE_1] и [PHONE_1]"
    )


def test_invalid_input():
    with pytest.raises(ValueError):
        mask_text(None, [])
    with pytest.raises(ValueError):
        mask_text("abc", None)
    with pytest.raises(ValueError):
        mask_text("abc", [Finding(0, 2, "IP"), Finding(1, 3, "IP")])
    with pytest.raises(ValueError):
        mask_text("abc", [Finding(0, 2, "UNKNOWN")])
    with pytest.raises(ValueError):
        mask_text("abc", [Finding(0, 1.5, "TOKEN")])


def test_no_original_phone():
    phone = "+1 202 555 0111"
    with patch(
        "masking.synthetic_value", side_effect=[phone, "+1 312 555 0123"]
    ):
        result = mask_text(phone, find_sensitive(phone), "synthetic")
    assert result.text == "+1 312 555 0123"


def test_phone_without_code():
    assert normalize("PHONE", "9001234567") == "79001234567"


def test_card_check_digit():
    with patch("masking.SEED", 1):
        for number in range(1, 31):
            assert not valid_card(fake_card("4242424242424242", number))


@pytest.mark.parametrize(
    "value, prefix",
    [
        ("+44 20 7946 0958", "+44"),
        ("+33123456789", "+33"),
        ("+81 3 1234 5678", "+81"),
        ("+86 10 1234 5678", "+86"),
        ("+358 40 123 4567", "+358"),
    ],
)
def test_international_phone(value, prefix):
    text = "tel=" + value
    result = mask_text(text, find_sensitive(text), "synthetic")
    phone = result.labels[0]
    assert phone.startswith(prefix)
    assert phone != value
    assert len(only_digits(phone)) == len(only_digits(value))
    assert re.sub(r"\d", "x", phone) == re.sub(r"\d", "x", value)
