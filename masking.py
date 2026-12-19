import base64
import random
import re
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address

from detector import KEY, KINDS, LABEL, Finding, valid_card

SEED = random.getrandbits(64)


@dataclass
class MaskedResult:
    """Результат одной проверки.

    Attributes:
        text: Строка после всех замен.
        findings: Фрагменты с позициями в исходном тексте.
        labels: Замены в том же порядке, что и фрагменты.
    """

    text: str
    findings: list
    labels: list


def only_digits(value):
    """Убирает из строки всё, кроме цифр.

    Args:
        value: Исходное значение.

    Returns:
        Строка цифр или пустая строка.
    """
    return re.sub(r"\D", "", value)


def replace_digits(value, digits):
    """Меняет цифры, сохраняя скобки, пробелы и дефисы.

    Args:
        value: Исходное значение.
        digits: Новые цифры без разделителей.

    Returns:
        Строка в исходном формате.

    Raises:
        ValueError: Лишние символы или другое количество цифр.
    """
    if len(only_digits(value)) != len(digits) or only_digits(digits) != digits:
        raise ValueError("Набор цифр не подходит для замены")
    result = ""
    i = 0
    for char in value:
        if char.isdecimal():
            result += digits[i]
            i += 1
        else:
            result += char
    return result


def fake_card(value, n):
    """Подставляет номер, который не проходит проверку Луна.

    Args:
        value: Номер с разделителями или без них.
        n: Порядковый номер замены.

    Returns:
        Вымышленный номер или None при неверной длине.
    """
    length = len(only_digits(value))
    if not 13 <= length <= 19:
        return None

    rng = random.Random(f"{SEED}:card:{n}")
    digits = rng.choice(["4", "51", "52", "54", "55", "2200", "2202"])
    while len(digits) < length:
        digits += str(rng.randint(0, 9))

    # Меняем контрольную цифру, чтобы вымышленная карта не прошла проверку.
    if valid_card(digits):
        last = (int(digits[-1]) + 1) % 10
        digits = digits[:-1] + str(last)
    return replace_digits(value, digits)


def fake_phone(value, rng):
    """Сохраняет код страны. Короткий местный номер заменяет полным.

    Args:
        value: Номер телефона.
        rng: Генератор случайных чисел.

    Returns:
        Строка с вымышленным номером.

    Raises:
        ValueError: В номере меньше 7 или больше 15 цифр.
    """
    digits = only_digits(value)
    if not 7 <= len(digits) <= 15:
        raise ValueError("Неверная длина телефона")
    if len(digits) < 10 and not value.startswith("+"):
        tail = str(rng.randint(1000000, 9999999))
        return f"+7 (000) {tail[:3]}-{tail[3:5]}-{tail[5:]}"
    if len(digits) == 11 and digits.startswith("1"):
        area = rng.choice([202, 212, 312, 415, 617])
        number = f"1{area}55501{rng.randrange(100):02d}"
        return replace_digits(value, number)

    prefix = ""
    if len(digits) == 11 and value.startswith(("+7", "8")):
        prefix = digits[0]
    elif value.startswith("+"):
        # Без пробела после кода оставляем первые три цифры.
        group = re.match(r"\+(\d{1,3})(?!\d)", value)
        prefix = group[1] if group else digits[:3]

    number = prefix
    while len(number) < len(digits):
        number += str(rng.randrange(10))
    return replace_digits(value, number)


def fake_email(rng, n):
    """Составляет почту на домене example.net.

    Args:
        rng: Генератор случайных чисел.
        n: Порядковый номер замены.

    Returns:
        Адрес с номером в имени.

    Raises:
        ValueError: Номер меньше единицы.
    """
    if n < 1:
        raise ValueError("Номер адреса должен быть положительным")
    name = rng.choice(["ivan", "oleg", "pavel", "olga", "vera", "irina"])
    return f"{name}{n}@example.net"


def token_part(data):
    """Кодирует часть токена в Base64 для URL.

    Args:
        data: Байты для кодирования.

    Returns:
        Строка без знаков равенства в конце.
    """
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def fake_token(value, rng):
    """Сохраняет форму JWT или делает обычный случайный токен.

    Args:
        value: Исходное значение.
        rng: Генератор случайных чисел.

    Returns:
        Вымышленный токен без действующей подписи.

    Raises:
        ValueError: Передана пустая строка.
    """
    if not value:
        raise ValueError("Пустой токен")
    if value.startswith("eyJ") and value.count(".") == 2:
        header = token_part(b'{"alg":"HS256","typ":"JWT"}')
        body = token_part(b'{"sub":"demo"}')
        signature = token_part(rng.randbytes(32))
        return f"{header}.{body}.{signature}"

    return token_part(rng.randbytes(24))


def fake_key(value, rng):
    """Заполняет блок ключа случайными данными.

    Args:
        value: Текст с заголовком ключа.
        rng: Генератор случайных чисел.

    Returns:
        Блок с тем же заголовком или None, если заголовка нет.
    """
    match = re.search(KEY, value)
    if not match:
        return None

    name = match.group(1)
    newline = "\r\n" if "\r\n" in value else "\n"

    lines = [f"-----BEGIN {name}-----"]
    for _ in range(6):
        data = rng.randbytes(48)
        line = base64.b64encode(data).decode()
        lines.append(line)
    lines.append(f"-----END {name}-----")
    return newline.join(lines)


def fake_mac(value, rng):
    """Подбирает MAC с теми же разделителями.

    Args:
        value: Исходный MAC-адрес.
        rng: Генератор случайных чисел.

    Returns:
        Строка с новым MAC-адресом.

    Raises:
        ValueError: Нужны 12 шестнадцатеричных цифр.
    """
    if not re.fullmatch(r"[a-fA-F0-9]{12}", normalize("MAC", value)):
        raise ValueError("Неверный MAC-адрес")
    first = rng.choice(["02", "06", "0a", "0e"])
    digits = first + rng.randbytes(5).hex()
    if value.isupper():
        digits = digits.upper()

    step = 2
    if ":" in value:
        separator = ":"
    elif "-" in value:
        separator = "-"
    elif "." in value:
        separator = "."
        step = 4
    else:
        return digits

    groups = []
    for i in range(0, 12, step):
        groups.append(digits[i:i + step])
    return separator.join(groups)


def fake_ip(value, rng):
    """Подбирает адрес той же версии IP.

    Args:
        value: IPv4 или IPv6 без порта.
        rng: Генератор случайных чисел.

    Returns:
        Строка с новым IP-адресом.

    Raises:
        ValueError: Исходный адрес записан неверно.
    """
    if ip_address(value).version == 6:
        start = IPv6Address("fd00::")
        return str(start + rng.getrandbits(120))

    network = rng.choice(["10.34", "10.18", "172.20", "192.168"])
    third = rng.randint(0, 255)
    fourth = rng.randint(1, 254)
    return f"{network}.{third}.{fourth}"


def synthetic_value(kind, value, n):
    """Выбирает способ замены по типу данных.

    Args:
        kind: Тип данных из detector.
        value: Исходное значение.
        n: Порядковый номер замены.

    Returns:
        Вымышленная строка или None для перехода к метке.

    Raises:
        ValueError: Неверный формат значения или номер замены.
    """
    if kind == "CARD":
        return fake_card(value, n)

    rng = random.Random(f"{SEED}:{kind}:{n}")
    if kind == "EMAIL":
        return fake_email(rng, n)
    if kind == "PHONE":
        return fake_phone(value, rng)
    if kind == "COOKIE":
        return rng.randbytes(16).hex()
    if kind == "TOKEN":
        return fake_token(value, rng)
    if kind == "PRIVATE_KEY":
        return fake_key(value, rng)
    if kind == "MAC":
        return fake_mac(value, rng)
    if kind == "IP":
        return fake_ip(value, rng)
    return None


def normalize(kind, value):
    """Приводит разные записи одного значения к общему виду.

    Args:
        kind: Тип данных из detector.
        value: Исходное значение.

    Returns:
        Строка для сравнения повторов.
    """
    if kind == "CARD":
        return only_digits(value)

    if kind == "MAC":
        for separator in [":", "-", "."]:
            value = value.replace(separator, "")
        return value.lower()

    if kind == "IP":
        address = value.split("%")[0]
        try:
            return str(ip_address(address))
        except ValueError:
            return value

    if kind == "PHONE":
        digits = only_digits(value)
        if len(digits) == 11 and digits.startswith("8"):
            return "7" + digits[1:]
        if len(digits) == 10 and not value.startswith("+"):
            return "7" + digits
        return digits

    if kind == "EMAIL":
        return value.lower()
    return value


def new_value(kind, value, mode, numbers, used):
    """Ищет замену, которая ещё не встречалась в тексте.

    Args:
        kind: Тип данных из detector.
        value: Исходное значение.
        mode: Режим labels или synthetic.
        numbers: Словарь счётчиков, обновляется при подборе.
        used: Множество уже занятых значений.

    Returns:
        Свободная метка или вымышленное значение.

    Raises:
        ValueError: Неверный режим, тип или формат данных.
    """
    if mode not in ("labels", "synthetic") or kind not in KINDS:
        raise ValueError("Неизвестный режим или тип данных")
    if mode == "synthetic":
        for _ in range(100):
            numbers[kind] = numbers.get(kind, 0) + 1
            fake = synthetic_value(kind, value, numbers[kind])
            if fake is None:
                break
            if fake not in used and normalize(kind, fake) not in used:
                return fake

    # Если все варианты заняты, используем свободную метку.
    counter_key = ("label", kind)
    while True:
        number = numbers.get(counter_key, 0) + 1
        numbers[counter_key] = number
        label = f"[{kind}_{number}]"
        if label not in used:
            return label


def mask_text(text, findings, mode="labels"):
    """Собирает текст из обычных фрагментов и замен.

    Args:
        text: Исходный текст.
        findings: Список Finding по порядку, без пересечений.
        mode: Режим labels или synthetic.

    Returns:
        MaskedResult с текстом, находками и заменами.

    Raises:
        ValueError: Ошибка во входных данных, режиме или границах.
    """
    if not isinstance(text, str):
        raise ValueError("Для замены нужен текст")
    if mode not in ("labels", "synthetic"):
        raise ValueError("Неизвестный режим замены")

    try:
        findings = list(findings)
    except TypeError as error:
        raise ValueError("Нужен список найденных фрагментов") from error
    used = set(LABEL.findall(text))
    previous_end = 0

    for item in findings:
        if not isinstance(item, Finding) or item.kind not in KINDS:
            raise ValueError("Неизвестный тип данных")
        if not all(type(pos) is int for pos in (item.start, item.end)):
            raise ValueError("Нужны целые позиции в строке")
        if (
            item.start < previous_end
            or item.end <= item.start
            or item.end > len(text)
        ):
            raise ValueError("Проверь границы фрагментов")
        previous_end = item.end

        if mode == "synthetic":
            original = text[item.start:item.end]
            used.add(original)
            used.add(normalize(item.kind, original))

    numbers = {}
    replacements = {}
    labels = []
    parts = []
    pos = 0

    for item in findings:
        value = text[item.start:item.end]
        key = (item.kind, normalize(item.kind, value))
        if key in replacements:
            replacement = replacements[key]
        else:
            replacement = new_value(item.kind, value, mode, numbers, used)
            replacements[key] = replacement
            used.add(replacement)
            if mode == "synthetic":
                used.add(normalize(item.kind, replacement))

        parts.append(text[pos:item.start])
        parts.append(replacement)
        labels.append(replacement)
        pos = item.end

    parts.append(text[pos:])
    result = "".join(parts)
    return MaskedResult(result, findings, labels)
