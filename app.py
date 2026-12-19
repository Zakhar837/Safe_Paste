import argparse
import sys
from pathlib import Path

from detector import find_sensitive
from masking import mask_text

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from tkinter.scrolledtext import ScrolledText
except ImportError as error:
    raise SystemExit("Для запуска нужен Python с Tkinter.") from error

COLORS = {
    "EMAIL": ("Почта", "#cce8ff"),
    "PHONE": ("Телефон", "#ccefd0"),
    "IP": ("IP", "#bcebea"),
    "MAC": ("MAC", "#dfd6ff"),
    "TOKEN": ("Токен", "#ffe29c"),
    "COOKIE": ("Cookie", "#ffcfb2"),
    "CARD": ("Карта", "#f7cfe0"),
    "PRIVATE_KEY": ("Ключ", "#ede0bb"),
}


def read_text(path):
    """Читает текст в UTF-8, в том числе с BOM.

    Args:
        path: Имя или путь к исходному файлу.

    Returns:
        Содержимое файла с исходными переводами строк.

    Raises:
        OSError: Не удалось открыть или прочитать файл.
        UnicodeError: Файл записан в другой кодировке.
    """
    with open(path, encoding="utf-8-sig", newline="") as file:
        return file.read()


def write_result(path, text, source=None):
    """Сохраняет обработанный текст отдельно от исходного файла.

    Args:
        path: Путь к результату.
        text: Обработанный текст.
        source: Путь к исходнику или None для вставки из буфера.

    Returns:
        None.

    Raises:
        ValueError: Выбран исходный файл или неверный путь.
        OSError: Запись или проверка пути не удалась.
    """
    path = Path(path)
    if source:
        source = Path(source)
        # У одного файла могут быть разные имена и ссылки.
        if path.resolve() == source.resolve() or (
            path.exists() and source.exists() and path.samefile(source)
        ):
            raise ValueError("Выбери другое имя, чтобы сохранить исходник.")
    with path.open("w", encoding="utf-8", newline="") as file:
        file.write(text)


def text_box(parent, title):
    """Добавляет поле с прокруткой и заголовком.

    Args:
        parent: Контейнер для поля.
        title: Подпись над текстом.

    Returns:
        Созданное поле ScrolledText.

    Raises:
        TclError: Не удалось создать поле.
    """
    box = ttk.LabelFrame(parent, text=title, padding=5)
    box.pack(side="left", fill="both", expand=True, padx=4)
    field = ScrolledText(
        box, wrap="word", width=35, height=12, font=("Consolas", 11)
    )
    field.pack(fill="both", expand=True)
    return field


class SafePasteApp:
    """Связывает окно, поиск и замену данных.

    Attributes:
        root: Главное окно Tkinter.
        demo_path: Путь к файлу для кнопки «Пример».
        output_path: Путь, предложенный при сохранении.
        source_path: Путь к открытому файлу или None.
        replacement_mode: Выбранный режим замены в StringVar.
        status: Строка состояния под полями.
        save_button: Кнопка сохранения в файл.
        copy_button: Кнопка копирования в буфер.
        input_text: Поле для исходного текста.
        output_text: Поле для результата только для чтения.
        tags: Подписи и счётчики по типам данных.
        result: Последний MaskedResult или None до проверки.
    """

    def __init__(self, root, demo=None, output=None):
        """Создаёт поля, кнопки и цветные счётчики.

        Args:
            root: Главное окно Tkinter.
            demo: Путь к файлу для кнопки «Пример».
            output: Путь, предложенный при сохранении.

        Returns:
            None.
        """
        self.root = root
        self.demo_path = demo or Path(__file__).with_name("demo.txt")
        self.output_path = output
        root.title("Безопасная вставка")
        root.geometry("1000x560")
        root.minsize(800, 360)
        self.source_path = None

        top = ttk.Frame(root, padding=8)
        top.pack(fill="x")
        for title, action in [
            ("Открыть файл", self.open_file),
            ("Пример", self.load_example),
            ("Проверить", self.analyze),
        ]:
            button = ttk.Button(top, text=title, command=action)
            button.pack(side="left", padx=2)
        ttk.Button(top, text="Очистить", command=self.clear_all).pack(
            side="right"
        )

        self.replacement_mode = tk.StringVar(root, "labels")
        for title, mode in [
            ("Метки", "labels"),
            ("Вымышленные данные", "synthetic"),
        ]:
            ttk.Radiobutton(
                top, text=title, variable=self.replacement_mode, value=mode
            ).pack(side="left", padx=10)
        self.replacement_mode.trace_add("write", self.change_mode)

        legend = ttk.Frame(root)
        legend.pack(fill="x", padx=6)
        bottom = ttk.Frame(root, padding=8)
        bottom.pack(side="bottom", fill="x")
        self.status = ttk.Label(bottom)
        self.status.pack(side="left")
        self.save_button = ttk.Button(
            bottom, text="Сохранить как…", command=self.save_result
        )
        self.copy_button = ttk.Button(
            bottom, text="Копировать", command=self.copy_result
        )
        self.save_button.pack(side="right")
        self.copy_button.pack(side="right", padx=6)

        panels = ttk.Frame(root, padding=4)
        panels.pack(fill="both", expand=True)
        self.input_text = text_box(panels, "Исходный текст")
        self.input_text.configure(undo=True)
        self.output_text = text_box(panels, "Результат")
        self.tags = {}
        for kind, (name, color) in COLORS.items():
            self.input_text.tag_configure(
                kind, background=color, foreground="black"
            )
            self.tags[kind] = tk.Label(
                legend, text=name, bg=color, fg="black", pady=3
            )
            self.tags[kind].pack(side="left", fill="x", expand=True, padx=2)
        self.input_text.bind("<<Modified>>", self.on_edit)
        self.show_result()

    def show_result(self, result=None):
        """Обновляет правое поле, подсветку и счётчики.

        Args:
            result: MaskedResult или None для сброса проверки.

        Returns:
            None.
        """
        self.result = result
        self.output_text.configure(state="normal")
        self.output_text.delete("1.0", "end")
        if result:
            self.output_text.insert("1.0", result.text)
        self.output_text.configure(state="disabled")
        state = "normal" if result else "disabled"
        self.copy_button.configure(state=state)
        self.save_button.configure(state=state)

        found = result.findings if result else []
        for kind, (name, _) in COLORS.items():
            self.input_text.tag_remove(kind, "1.0", "end")
            count = sum(item.kind == kind for item in found)
            self.tags[kind].configure(
                text=f"{name} · {count}" if result else name
            )
        for item in found:
            self.input_text.tag_add(
                item.kind, f"1.0+{item.start}c", f"1.0+{item.end}c"
            )
        if result:
            self.status.configure(text=f"Найдено фрагментов: {len(found)}")
        else:
            self.status.configure(
                text="Вставь текст слева и нажми «Проверить»."
            )

    def on_edit(self, event=None):
        """Запрещает копировать старый результат после правки текста.

        Args:
            event: Событие Tkinter или None при ручном вызове.

        Returns:
            None.
        """
        if not self.input_text.edit_modified():
            return
        self.input_text.edit_modified(False)
        if self.result:
            self.show_result()

    def analyze(self):
        """Ищет данные и показывает текст с заменами.

        Returns:
            None.
        """
        try:
            self.on_edit()
            text = self.input_text.get("1.0", "end-1c")
            # При смене режима границы в исходнике остаются прежними.
            if self.result:
                found = self.result.findings
            else:
                found = find_sensitive(text)
            mode = self.replacement_mode.get()
            self.show_result(mask_text(text, found, mode))
        except (TypeError, ValueError, tk.TclError) as error:
            self.show_result()
            messagebox.showerror("Не удалось проверить текст", str(error))

    def current_result(self):
        """Проверяет, менялся ли исходник после проверки.

        Returns:
            Обработанная строка или None, если нужна проверка.
        """
        self.on_edit()
        return self.result.text if self.result else None

    def change_mode(self, *args):
        """Обновляет замены, если текст уже проверен.

        Args:
            *args: Служебные аргументы события StringVar.

        Returns:
            None.
        """
        if self.current_result() is not None:
            self.analyze()

    def clear_all(self):
        """Очищает оба поля, историю ввода и путь к исходнику.

        Returns:
            None.
        """
        self.input_text.delete("1.0", "end")
        self.input_text.edit_reset()
        self.input_text.edit_modified(False)
        self.source_path = None
        self.show_result()

    def load_example(self):
        """Открывает файл для кнопки «Пример».

        Returns:
            None.
        """
        self.open_file(self.demo_path)

    def open_file(self, path=None):
        """Загружает файл в левое поле.

        Args:
            path: Путь к файлу или None для выбора через окно.

        Returns:
            None.
        """
        try:
            path = path or filedialog.askopenfilename()
            if not path:
                return
            text = read_text(path)
            self.clear_all()
            self.source_path = Path(path)
            self.input_text.insert("1.0", text)
            self.input_text.edit_reset()
            self.input_text.edit_modified(False)
            self.status.configure(text="Файл открыт. Нажми «Проверить».")
        except (OSError, ValueError, tk.TclError) as error:
            messagebox.showerror("Не удалось открыть файл в UTF-8", str(error))

    def copy_result(self):
        """Копирует актуальный результат в буфер обмена.

        Returns:
            None.
        """
        text = self.current_result()
        if text is None:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.status.configure(text="Скопировано.")
        except tk.TclError as error:
            messagebox.showerror("Не удалось скопировать", str(error))

    def save_result(self):
        """Предлагает выбрать файл и сохраняет результат.

        Returns:
            None.
        """
        text = self.current_result()
        if text is None:
            return
        try:
            options = {
                "initialfile": "cleaned.txt",
                "defaultextension": ".txt",
            }
            if self.output_path:
                path = Path(self.output_path)
                options["initialdir"] = str(path.parent)
                options["initialfile"] = path.name
            name = filedialog.asksaveasfilename(**options)
            if name:
                write_result(name, text, self.source_path)
                self.status.configure(text="Файл сохранён.")
        except (OSError, ValueError, RuntimeError, tk.TclError) as error:
            messagebox.showerror("Не удалось сохранить", str(error))


def main(argv=None):
    """Читает параметры командной строки и запускает окно.

    Args:
        argv: Список аргументов или None для чтения из консоли.

    Returns:
        Код выхода 0 при успехе и 1 при ошибке Tkinter.

    Raises:
        SystemExit: Запрошена справка или неверно заданы параметры.
    """
    parser = argparse.ArgumentParser(description="Безопасная вставка")
    parser.add_argument("--input", type=Path, help="Открыть файл при запуске")
    parser.add_argument(
        "--output", type=Path, help="Предложить путь при сохранении"
    )
    parser.add_argument("--demo", type=Path, help="Файл для кнопки «Пример»")
    args = parser.parse_args(argv)
    try:
        root = tk.Tk()
        app = SafePasteApp(root, args.demo, args.output)
        if args.input:
            app.open_file(args.input)
        root.mainloop()
        return 0
    except tk.TclError as error:
        print(f"Не удалось открыть окно: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
