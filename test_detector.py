import pytest

from detector import (
    Finding,
    cookies,
    find_addresses,
    find_numbers,
    find_sensitive,
    merge,
    read_value,
    valid_card,
)


def test_card():
    assert valid_card("4242 4242 4242 4242")


def test_wrong_card():
    assert not valid_card("4242 4242 4242 4241")
    assert not valid_card("1234")


@pytest.mark.parametrize(
    "text, kind, value",
    [
        ("Authorization: Basic ZGVtbw==", "TOKEN", "ZGVtbw=="),
        ("X-Auth-Token: demo123", "TOKEN", "demo123"),
        ("X-Access-Token: demo123", "TOKEN", "demo123"),
        ("Authorization: Token demo123", "TOKEN", "demo123"),
        ('{"Authorization": "Token demo123"}', "TOKEN", "demo123"),
        ("card=4242 4242 4242 4242 200", "CARD", "4242 4242 4242 4242"),
        ("4242424242424242 404", "CARD", "4242424242424242"),
        ("200 4242424242424242", "CARD", "4242424242424242"),
        ("84951234567", "PHONE", "84951234567"),
        ("user=a@ex.ru", "EMAIL", "a@ex.ru"),
        ("ip=10.0.0.1:8080", "IP", "10.0.0.1"),
        ("mac=AA:BB:CC:11:22:33", "MAC", "AA:BB:CC:11:22:33"),
        ("tel=+7 (900) 123-45-67", "PHONE", "+7 (900) 123-45-67"),
        ("card=4242 4242 4242 4242", "CARD", "4242 4242 4242 4242"),
        ("Authorization: Bearer abc123", "TOKEN", "abc123"),
        ("Cookie: sid=a@ex.ru", "COOKIE", "a@ex.ru"),
        (
            "log\n-----BEGIN PRIVATE KEY-----\ntest",
            "PRIVATE_KEY",
            "-----BEGIN PRIVATE KEY-----\ntest",
        ),
    ],
)
def test_search(text, kind, value):
    found = find_sensitive(text)
    assert len(found) == 1
    item = found[0]
    assert item.kind == kind
    assert text[item.start:item.end] == value


@pytest.mark.parametrize(
    "text",
    [
        "",
        "status=401",
        "version=1.2.3.4",
        "ip=999.0.0.1",
        "phone=123",
        "order_id=4242424242424242",
        "token=[TOKEN_1]",
    ],
)
def test_nothing_found(text):
    assert find_sensitive(text) == []


def test_cookies():
    text = "sid=abc; theme=dark"
    found = cookies(text, 0, False)
    assert [text[i.start:i.end] for i in found] == ["abc", "dark"]
    assert cookies(text, 0, True) == [Finding(4, 7, "COOKIE")]


def test_no_cookie_value():
    assert cookies("sid", 0, False) == []


def test_overlap():
    found = [Finding(0, 7, "EMAIL"), Finding(0, 7, "COOKIE")]
    assert merge("a@ex.ru", found) == [Finding(0, 7, "COOKIE")]


def test_no_overlap():
    found = [Finding(0, 3, "TOKEN"), Finding(4, 7, "TOKEN")]
    assert merge("abc def", found) == found


def test_quoted_value():
    text = 'token="abc def"'
    assert read_value(text, 6, "TOKEN") == Finding(7, 14, "TOKEN")


def test_query():
    text = "?token=abc&lang=ru"
    assert read_value(text, 7, "TOKEN", True) == Finding(7, 10, "TOKEN")


def test_empty_value():
    assert read_value("token=", 6, "TOKEN") == Finding(6, 6, "TOKEN")
    assert cookies("sid=; other=", 0, False) == []


def test_bad_start():
    with pytest.raises(ValueError):
        read_value("", -1, "TOKEN")
    with pytest.raises(ValueError):
        cookies("sid=abc", 9, False)


def test_cookie_quotes():
    text = 'sid="one two"; lang=ru'
    items = cookies(text, 0, False)
    assert [text[i.start:i.end] for i in items] == ["one two", "ru"]


def test_addresses():
    assert find_addresses("2001:db8::1", {}) == [Finding(0, 11, "IP")]
    assert find_addresses("aabbcc112233", {0: "mac"}) == [
        Finding(0, 12, "MAC")
    ]


def test_wrong_addresses():
    assert find_addresses("999.0.0.1 aabbcc112233", {}) == []
    assert find_addresses("1.2.3.4", {0: "version"}) == []


def test_local_number():
    assert find_numbers("1234567", {0: "tel"}) == [Finding(0, 7, "PHONE")]
    assert find_numbers("1234567", {}) == []


def test_mobile_or_order():
    assert find_numbers("89001234567", {}) == [Finding(0, 11, "PHONE")]
    assert find_numbers("89001234567", {0: "orderid"}) == []


def test_ignore_label_and_empty_fragment():
    items = [Finding(0, 9, "TOKEN"), Finding(9, 9, "TOKEN")]
    assert merge("[TOKEN_1]", items) == []


def test_not_text():
    with pytest.raises(ValueError):
        find_sensitive(None)


@pytest.mark.parametrize(
    "text",
    [
        'API_KEY = os.getenv("MY_API_KEY")',
        "token = os.environ['TOKEN']",
        "api_key = os.environ.get('API_KEY')",
        "order_id=84951234567",
        "card=4242 4242 4242 4241 200",
        "name@host",
        "aa:bb:cc:dd",
        "Bearer ",
        "Cookie: sid=",
        "-----BEGIN PUBLIC KEY-----",
        "4242 4242 4242 4241",
    ],
)
def test_similar_but_wrong(text):
    assert find_sensitive(text) == []


@pytest.mark.parametrize(
    "text, value",
    [
        ('"authorization": "Bearer abc"', "abc"),
        ("Bearer xyz&foo=abc", "xyz"),
        ("eyJabc.def.ghi", "eyJabc.def.ghi"),
        (r'token="a\"b"', r"a\"b"),
    ],
)
def test_token_in_log(text, value):
    (item,) = find_sensitive(text)
    assert item.kind == "TOKEN"
    assert text[item.start:item.end] == value


def test_cookie_in_json():
    text = r"Cookie: a=\"a b\" ; b=x"
    found = find_sensitive(text)
    assert [text[i.start:i.end] for i in found] == ["a b", "x"]


def test_set_cookie():
    text = "Set-Cookie: id=abc; Path=/; Secure"
    assert find_sensitive(text) == [Finding(15, 18, "COOKIE")]


def test_short_phone():
    assert find_sensitive("tel=нет") == []
    assert find_sensitive("+7 000") == []


def test_card_with_letter():
    assert not valid_card("4242A424242424242")


def test_key_in_quotes():
    text = 'API_KEY = "os.getenv(test)"'
    (value,) = find_sensitive(text)
    assert text[value.start:value.end] == "os.getenv(test)"
