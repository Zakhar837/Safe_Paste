import runpy
import tkinter as tk
from pathlib import Path
from unittest.mock import patch

import pytest

import app
from app import SafePasteApp


def test_utf8_file(tmp_path):
    path = tmp_path / "пример.txt"
    path.write_bytes("Привет\r\nмир".encode("utf-8-sig"))
    assert app.read_text(path) == "Привет\r\nмир"


def test_invalid_utf8(tmp_path):
    path = tmp_path / "bad.txt"
    path.write_bytes(b"\xff")
    with pytest.raises(UnicodeError):
        app.read_text(path)


def test_save_copy(tmp_path):
    source = tmp_path / "in.txt"
    target = tmp_path / "out.txt"
    source.write_text("token=abc", encoding="utf-8")
    app.write_result(target, "token=[TOKEN_1]", source)
    assert app.read_text(target) == "token=[TOKEN_1]"
    with pytest.raises(ValueError):
        app.write_result(source, "другой текст", source)
    assert app.read_text(source) == "token=abc"


def test_launch():
    with patch("app.tk.Tk") as root, patch("app.SafePasteApp") as ui:
        assert app.main(["--input", "a.txt", "--output", "b.txt"]) == 0
        ui.assert_called_once_with(root.return_value, None, Path("b.txt"))
        ui.return_value.open_file.assert_called_once_with(Path("a.txt"))
        root.return_value.mainloop.assert_called_once()


def test_no_display(capsys):
    with patch("app.tk.Tk", side_effect=tk.TclError("Нет экрана")):
        assert app.main([]) == 1
        assert "Нет экрана" in capsys.readouterr().err


@pytest.fixture(scope="module")
def screen():
    try:
        root = tk.Tk()
    except tk.TclError as error:
        if "display" in str(error).lower():
            pytest.skip("Для этого теста нужен экран")
        raise
    root.withdraw()
    yield root
    root.destroy()


@pytest.fixture
def gui(screen):
    frame = tk.Toplevel(screen)
    frame.withdraw()
    yield SafePasteApp(frame)
    frame.destroy()


@pytest.mark.parametrize(
    "original, expected",
    [
        ("token=abc", "token=[TOKEN_1]"),
        ("status=401", "status=401"),
        ("X-Auth-Token: demo", "X-Auth-Token: [TOKEN_1]"),
        ("card=4242 4242 4242 4242 200", "card=[CARD_1] 200"),
        ('API_KEY = os.getenv("MY_KEY")', 'API_KEY = os.getenv("MY_KEY")'),
    ],
)
def test_analyze(gui, original, expected):
    gui.input_text.insert("1.0", original)
    gui.analyze()
    assert gui.current_result() == expected
    assert gui.output_text.get("1.0", "end-1c") == expected


def test_open_and_save(gui, tmp_path):
    source = tmp_path / "лог.txt"
    target = tmp_path / "копия.txt"
    source.write_text("Ошибка 401, token=abc", encoding="utf-8")
    gui.open_file(source)
    gui.analyze()
    with patch("app.filedialog.asksaveasfilename", return_value=str(target)):
        gui.save_result()
    assert app.read_text(target) == "Ошибка 401, token=[TOKEN_1]"
    assert app.read_text(source) == "Ошибка 401, token=abc"


def test_missing_file(gui, tmp_path):
    gui.input_text.insert("1.0", "старый текст")
    with patch("app.messagebox.showerror") as error:
        gui.open_file(tmp_path / "missing.txt")
        error.assert_called_once()
    assert gui.input_text.get("1.0", "end-1c") == "старый текст"


def test_cannot_overwrite_original(gui, tmp_path):
    path = tmp_path / "log.txt"
    path.write_text("token=abc", encoding="utf-8")
    gui.open_file(path)
    gui.analyze()
    with (
        patch("app.filedialog.asksaveasfilename", return_value=str(path)),
        patch("app.messagebox.showerror") as error,
    ):
        gui.save_result()
        error.assert_called_once()
    assert app.read_text(path) == "token=abc"


def test_save_before_check(gui):
    with patch("app.filedialog.asksaveasfilename") as dialog:
        gui.save_result()
        dialog.assert_not_called()


def test_cancel_dialog(gui, tmp_path):
    gui.output_path = tmp_path / "copy.txt"
    gui.input_text.insert("1.0", "token=abc")
    gui.analyze()
    with patch("app.filedialog.asksaveasfilename", return_value="") as dialog:
        gui.save_result()
        assert dialog.call_args.kwargs["initialfile"] == "copy.txt"
    assert not gui.output_path.exists()
    with patch("app.filedialog.askopenfilename", return_value=""):
        gui.open_file()
    assert gui.current_result() == "token=[TOKEN_1]"


@pytest.fixture
def clipboard(gui):
    # Тесты не должны стирать то, что пользователь скопировал до запуска.
    with (
        patch.object(gui.root, "clipboard_clear") as clear,
        patch.object(gui.root, "clipboard_append") as copy,
    ):
        yield clear, copy


def test_copy(gui, clipboard):
    clear, copy = clipboard
    gui.input_text.insert("1.0", "a@ex.ru")
    gui.analyze()
    gui.copy_result()
    clear.assert_called_once()
    copy.assert_called_once_with("[EMAIL_1]")


def test_copy_before_check(gui, clipboard):
    clear, copy = clipboard
    gui.copy_result()
    clear.assert_not_called()
    copy.assert_not_called()


def test_no_clipboard(gui, clipboard):
    _, copy = clipboard
    gui.input_text.insert("1.0", "192.0.2.1")
    gui.analyze()
    copy.side_effect = tk.TclError("Буфер занят")
    with patch("app.messagebox.showerror") as error:
        gui.copy_result()
        error.assert_called_once()


def test_edit_after_check(gui):
    gui.input_text.insert("1.0", "token=abc")
    gui.analyze()
    assert gui.current_result() == "token=[TOKEN_1]"
    assert gui.input_text.tag_ranges("TOKEN")
    assert gui.output_text.get("1.0", "end-1c") == "token=[TOKEN_1]"
    gui.input_text.insert("end", "123")
    assert gui.current_result() is None
    assert not gui.input_text.tag_ranges("TOKEN")
    assert gui.copy_button.instate(["disabled"])
    assert gui.output_text.get("1.0", "end-1c") == ""


def test_change_mode(gui):
    gui.replacement_mode.set("synthetic")
    assert gui.result is None
    gui.input_text.insert("1.0", "a@ex.ru")
    gui.analyze()
    assert gui.current_result().endswith("@example.net")
    gui.replacement_mode.set("labels")
    assert gui.current_result() == "[EMAIL_1]"


def test_analysis_error(gui):
    gui.replacement_mode.set("other")
    with patch("app.messagebox.showerror") as error:
        gui.analyze()
        error.assert_called_once()
    assert gui.current_result() is None


def test_example_and_clear(gui):
    gui.load_example()
    gui.analyze()
    assert len(gui.result.findings) == 12
    assert gui.current_result().count("[EMAIL_1]") == 2
    gui.clear_all()
    assert gui.source_path is None
    assert gui.current_result() is None
    assert gui.input_text.get("1.0", "end-1c") == ""


def test_missing_example(gui, tmp_path):
    gui.demo_path = tmp_path / "missing.txt"
    with patch("app.messagebox.showerror") as error:
        gui.load_example()
        error.assert_called_once()
    assert gui.source_path is None


def test_text_box(gui):
    box = app.text_box(gui.root, "Пример")
    assert box.get("1.0", "end-1c") == ""
    parent = tk.Frame(gui.root)
    parent.destroy()
    with pytest.raises(tk.TclError):
        app.text_box(parent, "Нет окна")


def test_help(capsys):
    with (
        patch("sys.argv", ["app.py", "--help"]),
        pytest.raises(SystemExit) as exit_code,
    ):
        runpy.run_path(app.__file__, run_name="__main__")
    assert exit_code.value.code == 0
    assert "--input" in capsys.readouterr().out


def test_missing_tkinter():
    with (
        patch.dict("sys.modules", {"tkinter": None}),
        pytest.raises(SystemExit, match="Tkinter"),
    ):
        runpy.run_path(app.__file__, run_name="__main__")


@pytest.mark.parametrize("mode", ["labels", "synthetic"])
def test_login_log(gui, mode):
    text = (
        "X-Access-Token: demo123\n"
        "Authorization: Token demo123\n"
        "card=4242 4242 4242 4242 200\n"
        "84951234567\n"
        'API_KEY = os.getenv("MY_API_KEY")'
    )
    gui.input_text.insert("1.0", text)
    gui.replacement_mode.set(mode)
    gui.analyze()
    result = gui.current_result()
    assert "demo123" not in result
    assert "4242 4242 4242 4242" not in result
    assert "84951234567" not in result
    assert " 200\n" in result
    assert 'API_KEY = os.getenv("MY_API_KEY")' in result
    assert gui.result.labels[0] == gui.result.labels[1]
