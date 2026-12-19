import re
from dataclasses import dataclass
from ipaddress import ip_address


@dataclass
class Finding:
    """Положение фрагмента в исходном тексте.

    Attributes:
        start: Индекс первого символа, начиная с нуля.
        end: Индекс сразу после фрагмента.
        kind: Тип данных, например EMAIL или IP.
    """

    start: int
    end: int
    kind: str


# Порядок задаёт приоритет, если почта попала внутрь cookie или токена.
KINDS = [
    "PRIVATE_KEY",
    "COOKIE",
    "TOKEN",
    "EMAIL",
    "MAC",
    "IP",
    "CARD",
    "PHONE",
]

LABEL = re.compile(r"\[(?:" + "|".join(KINDS) + r"|IPV4|PASSWORD|INN)_\d+\]")

EMAIL = (
    r"(?<![\w.%+#-])"
    r"[\w%+#-]+(?:[.'!$^&*|~`][\w%+#-]+)*"
    r"@(?:[\w-]+\.)+"
    r"(?:xn--[\w-]+|[^\W\d_]{2,})(?![\w-])"
)
JWT = r"\beyJ[\w-]+\.[\w-]+\.[\w-]+(?![\w-])"
KEY = r"-----BEGIN ((?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?)-----"
FIELD = r"""(?<![\w-])["']?([^\W\d][\w-]*)["']?[ \t]*[:=][ \t]*"""
PAIR = re.compile(r"[ \t]*[\w!#$%&'*+.^`|~-]+[ \t]*=[ \t]*")
PHONE = re.compile(r"\+?\(?[0-9][0-9 ().-]*[0-9]")
BEARER = re.compile(r"(?<![\w-])Bearer[ \t]+", re.IGNORECASE)

AUTH_SCHEME = re.compile(r"(?:Bearer|Token|Basic)[ \t]+", re.IGNORECASE)
ENV_VALUE = re.compile(r"(?:os\.)?(getenv|environ\.get|environ)\s*[\[(]")

TOKENS = {
    "token",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "apitoken",
    "authtoken",
    "sessiontoken",
    "clientsecret",
    "apikey",
    "xapikey",
    "xauthtoken",
    "xaccesstoken",
    "xapitoken",
}
PHONES = {
    "phone",
    "phonenumber",
    "tel",
    "telephone",
    "mobile",
    "телефон",
    "номертелефона",
}
MACS = {"mac", "macaddress", "srcmac", "dstmac", "hwaddr", "мак", "macадрес"}

SKIP = {
    "id",
    "order",
    "orderid",
    "requestid",
    "номерзаказа",
    "заказ",
    "inn",
    "инн",
    "version",
    "версия",
    "appversion",
    "release",
    "build",
}


def read_value(text, start, kind, query=False):
    """Определяет границы значения без внешних кавычек.

    Args:
        text: Исходная строка.
        start: Позиция после знака равенства или двоеточия.
        kind: Тип значения, TOKEN или COOKIE.
        query: True, если значение взято из параметров URL.

    Returns:
        Finding с границами, равными для пустого значения.

    Raises:
        ValueError: Начало за пределами строки.
    """
    if not 0 <= start <= len(text):
        raise ValueError("Начало значения за пределами текста")
    for quote in ('"', "'", '\\"'):
        if text.startswith(quote, start):
            start += len(quote)
            end = start

            while end < len(text) and text[end] not in "\r\n":
                if text.startswith(quote, end):
                    break
                if (
                    text[end] == "\\"
                    and end + 1 < len(text)
                    and text[end + 1] not in "\r\n"
                ):
                    end += 1
                end += 1

            return Finding(start, end, kind)

    marker = LABEL.match(text, start)
    end = marker.end() if marker else start

    stop = "&;#\"'<>" if query else ",;}])(\"'<>"

    if kind == "COOKIE":
        stop = ";\"'"

    while (
        end < len(text) and not text[end].isspace() and text[end] not in stop
    ):
        if (
            kind == "TOKEN"
            and text[end] == "&"
            and re.match(r"&[\w.-]+=", text[end:])
        ):
            break
        end += 1

    return Finding(start, end, kind)


def cookies(text, start, only_first):
    """Разбирает пары имени и значения в заголовке cookie.

    Args:
        text: Исходная строка.
        start: Позиция перед первой парой.
        only_first: True для Set-Cookie, False для Cookie.

    Returns:
        Список непустых значений в виде объектов Finding.

    Raises:
        ValueError: Позиция за пределами строки.
    """
    result = []

    if not 0 <= start <= len(text):
        raise ValueError("Начало cookie за пределами текста")
    pair = PAIR.match(text, start)

    while pair:
        item = read_value(text, pair.end(), "COOKIE")
        if item.start < item.end:
            result.append(item)

        # У Set-Cookie после первой пары идут параметры, например Path.
        if only_first:
            break

        pos = item.end

        if text.startswith('\\"', pair.end()):
            pos += 2
        elif text.startswith(('"', "'"), pair.end()):
            pos += 1

        while pos < len(text) and text[pos] in " \t":
            pos += 1

        if not text.startswith(";", pos):
            break

        pair = PAIR.match(text, pos + 1)

    return result


def valid_card(number):
    """Проверяет длину номера и контрольную сумму Луна.

    Args:
        number: Строка с цифрами, пробелами или дефисами.

    Returns:
        True, если формат и контрольная сумма подходят.
    """
    if not re.fullmatch(r"[0-9 -]+", number):
        return False
    digits = re.sub(r"\D", "", number)

    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False

    total = 0
    # В алгоритме Луна отсчёт начинается с последней цифры справа.
    for i, char in enumerate(reversed(digits)):
        digit = int(char)
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit

    return total % 10 == 0


def find_addresses(text, fields):
    """Находит MAC, IPv4 и IPv6. Порт остаётся в тексте.

    Args:
        text: Исходная строка.
        fields: Словарь позиций значений и имён полей.

    Returns:
        Список объектов Finding для сетевых адресов.
    """
    found = []

    formats = ("xx:xx:xx:xx:xx:xx", "xx-xx-xx-xx-xx-xx", "xxxx.xxxx.xxxx")
    address = r"(?<![\w.%-])[a-fA-F0-9:.-]+(?:%[\w~-]+)?(?![\w.:%-])"
    for m in re.finditer(address, text):
        key = fields.get(m.start())

        if key in SKIP:
            continue

        value = m.group().rstrip(".")

        shape = re.sub(r"[a-fA-F0-9]", "x", value)

        if shape in formats or (key in MACS and shape == "xxxxxxxxxxxx"):
            kind = "MAC"
        else:
            if "." not in value and ":" not in value:
                continue

            if value.count(":") == 1 and value.split(":")[1].isdigit():
                value = value.split(":")[0]

            try:
                ip_address(value)
            except ValueError:
                continue

            kind = "IP"

        found.append(Finding(m.start(), m.start() + len(value), kind))

    return found


def find_numbers(text, fields):
    """Отличает телефоны и карты от номеров заказов.

    Args:
        text: Исходная строка.
        fields: Словарь позиций значений и имён полей.

    Returns:
        Список объектов Finding для телефонов и карт.
    """
    found = []

    starts = {pos for pos, key in fields.items() if key in PHONES}

    russian = r"8[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}(?![\w-])"

    for m in re.finditer(r"(?<![\w+.-])(\+[1-9]|" + russian + ")", text):
        if fields.get(m.start()) not in SKIP:
            starts.add(m.start())

    for start in sorted(starts):
        m = PHONE.match(text, start)

        if not m:
            continue

        number = m.group()
        end = m.end()

        digits = re.sub(r"\D", "", number)

        if number.startswith(("+7", "+1")) or (
            number.startswith("8") and len(digits) >= 11
        ):
            phone = re.match(r"(?:\D*\d){11}(?= |$)", number)

            if not phone:
                continue

            end = start + phone.end()

        elif not 7 <= len(digits) <= 15:
            continue

        if end == len(text) or not re.match(r"[\w-]", text[end]):
            found.append(Finding(start, end, "PHONE"))

    card = r"(?<![\w+.-])[0-9](?:[ -]?[0-9]){12,18}(?![\w-]|\.\w)"
    for m in re.finditer(card, text):
        field = fields.get(m.start())
        if field in SKIP or field in PHONES:
            continue
        number = m.group()
        start, end = m.span()
        if not valid_card(number):
            # В логе к номеру иногда прилипает код ответа, например 200.
            left, _, last = number.rpartition(" ")
            first, _, right = number.partition(" ")
            if re.fullmatch(r"[1-5]\d\d", last) and valid_card(left):
                end = start + len(left)
            elif re.fullmatch(r"[1-5]\d\d", first) and valid_card(right):
                start = end - len(right)
            else:
                continue
        found.append(Finding(start, end, "CARD"))

    return found


def merge(text, found):
    """Объединяет пересечения по приоритету из KINDS.

    Args:
        text: Исходная строка.
        found: Найденные фрагменты в любом порядке.

    Returns:
        Упорядоченный список Finding без повторов и готовых меток.
    """
    result = []

    for item in sorted(found, key=lambda x: x.start):
        if item.start == item.end or LABEL.fullmatch(
            text, item.start, item.end
        ):
            continue

        if result and item.start < result[-1].end:
            last = result[-1]

            last.end = max(last.end, item.end)

            if KINDS.index(item.kind) < KINDS.index(last.kind):
                last.kind = item.kind

        else:
            result.append(Finding(item.start, item.end, item.kind))

    return result


def find_sensitive(text):
    """Ищет данные восьми типов за один вызов.

    Args:
        text: Исходная строка.

    Returns:
        Список Finding слева направо. При отсутствии совпадений пуст.

    Raises:
        ValueError: Вместо строки передан другой тип данных.
    """
    if not isinstance(text, str):
        raise ValueError("Для поиска нужен текст")

    found = []
    fields = {}

    for m in re.finditer(FIELD, text):
        key = m[1].lower().replace("-", "").replace("_", "")
        start = m.end()

        quoted = text.startswith(('"', "'"), start)
        if key in TOKENS:
            query = m.start() > 0 and text[m.start() - 1] in "?&"
            # В API_KEY = os.getenv("KEY") записано имя переменной.
            assignment = "=" in m.group() and not query
            if assignment and ENV_VALUE.match(text, start):
                continue
            found.append(read_value(text, start, "TOKEN", query))

        if quoted:
            start += 1
        fields[start] = key

        if key == "authorization":
            prefix = AUTH_SCHEME.match(text, start)
            if prefix:
                if quoted:
                    value = read_value(text, start - 1, "TOKEN")
                    value.start = prefix.end()
                else:
                    value = read_value(text, prefix.end(), "TOKEN")
                found.append(value)

        if key in ("cookie", "setcookie"):
            found.extend(cookies(text, start, key == "setcookie"))

    for m in BEARER.finditer(text):
        found.append(read_value(text, m.end(), "TOKEN"))

    for m in re.finditer(JWT, text):
        found.append(Finding(m.start(), m.end(), "TOKEN"))

    for m in re.finditer(EMAIL, text, re.IGNORECASE):
        found.append(Finding(m.start(), m.end(), "EMAIL"))

    # Если конец ключа обрезан, скрываем весь оставшийся фрагмент.
    block = KEY + r".*?(?:-----END \1-----|\Z)"
    for m in re.finditer(block, text, re.DOTALL):
        found.append(Finding(m.start(), m.end(), "PRIVATE_KEY"))

    found.extend(find_addresses(text, fields))
    found.extend(find_numbers(text, fields))

    return merge(text, found)
