import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tkinter
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from unittest import mock

from dlq import __main__ as cli
from dlq import checker, sandbox, ui, watch
try:
    from dlq import autostart
except ImportError:
    autostart = None

SEVEN = checker.SEVEN_ZIP


def real_tk(test):
    """建一個藏起來的真 Tk 根視窗。這台環境偶爾讀不到 tk.tcl／init.tcl：重試後仍不行就略過。"""
    for attempt in range(3):
        try:
            root = tkinter.Tk()
            break
        except tkinter.TclError as e:
            if attempt == 2:
                test.skipTest(f"Tk 起不來（環境問題，不是程式錯誤）：{e}")
    root.withdraw()
    test.addCleanup(root.destroy)
    return root


class Base(unittest.TestCase):
    def setUp(self):
        base = Path(tempfile.gettempdir()) / "claude"
        base.mkdir(exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(prefix="claude_dlq_", dir=base))
        self.addCleanup(shutil.rmtree, self.dir)

    def zip(self, names, filename="t.zip", data=b"fake text", method=zipfile.ZIP_STORED):
        path = self.dir / filename
        with zipfile.ZipFile(path, "w", method) as z:
            for n in names:
                z.writestr(n, data)
        return path

    def assertFinding(self, result, level, word):
        self.assertTrue(
            any(f.level == level and word in f.reason for f in result.findings),
            f"沒有「{level}／{word}」：{result.findings}")


class ZipTests(Base):
    def test_clean(self):
        r = checker.check(self.zip(["報告.pdf", "照片/a.jpg", "v1.2 說明.txt"]))
        self.assertEqual(r.findings, [])
        self.assertEqual(r.level, checker.OK)

    def test_executables(self):
        for name in ["a.exe", "b.SCR", "c.lnk", "d.js", "e.iso", "f.exe. ", "資料夾/g.bat"]:
            with self.subTest(name=name):
                self.assertFinding(checker.check(self.zip([name])), checker.DANGER, "執行")

    def test_folder_name_is_not_executable(self):
        self.assertEqual(checker.check(self.zip(["example.com/", "example.com/a.txt"])).findings, [])

    def test_double_extension(self):
        self.assertFinding(checker.check(self.zip(["報告.pdf.exe"])), checker.DANGER, "假裝")

    def test_padding(self):
        r = checker.check(self.zip(["報告.pdf" + "\u3000" * 30 + ".exe"]))
        self.assertFinding(r, checker.DANGER, "空白")

    def test_rlo(self):
        r = checker.check(self.zip(["發票\u202efdp.exe"]))
        self.assertFinding(r, checker.DANGER, "方向")
        self.assertNotIn("\u202e", checker.report(r))

    def test_path_traversal(self):
        for name in ["../x.txt", "a/../../x.txt", "/abs.txt", "C:/x.txt", "..\\x.txt"]:
            with self.subTest(name=name):
                self.assertFinding(checker.check(self.zip([name])), checker.DANGER, "資料夾以外")

    def test_startup(self):
        r = checker.check(self.zip(["AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/a.txt"]))
        self.assertFinding(r, checker.DANGER, "開機")

    def test_encrypted(self):
        path = self.zip(["合約.pdf"])
        raw = bytearray(path.read_bytes())
        raw[raw.index(b"PK\x03\x04") + 6] |= 1
        raw[raw.index(b"PK\x01\x02") + 8] |= 1
        path.write_bytes(raw)
        self.assertFinding(checker.check(path), checker.CAUTION, "密碼")

    def test_nested(self):
        self.assertFinding(checker.check(self.zip(["裡面.zip"])), checker.CAUTION, "又包")

    def test_ratio(self):
        path = self.zip(["big.txt"], data=b"0" * (20 * 1024 * 1024), method=zipfile.ZIP_DEFLATED)
        self.assertFinding(checker.check(path), checker.DANGER, "膨脹")

    def test_big5_names(self):
        # 模擬舊版壓縮軟體：檔名是 Big5 且沒有 UTF-8 旗標（「功」第二個位元組是反斜線）
        path = self.zip(["XXXX.txt"])
        path.write_bytes(path.read_bytes().replace(b"XXXX", "成功".encode("cp950")))
        r = checker.check(path)
        self.assertEqual(r.names, ["成功.txt"])

    def test_broken_is_not_clean(self):
        path = self.dir / "壞掉.zip"
        path.write_bytes(b"not a zip")
        self.assertFinding(checker.check(path), checker.CAUTION, "無法檢查")

    def test_single_file(self):
        path = self.dir / "發票.pdf.exe"
        path.write_bytes(b"fake")
        self.assertFinding(checker.check(path), checker.DANGER, "假裝")

    def test_no_seven_zip(self):
        path = self.dir / "a.7z"
        path.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\0" * 30)
        r = checker.check(path, seven_zip=self.dir / "none.exe")
        self.assertFinding(r, checker.CAUTION, "無法檢查此格式")


@unittest.skipUnless(SEVEN.exists(), "沒有 7-Zip")
class SevenZipTests(Base):
    def make(self, names, *extra):
        src = self.dir / "src"
        src.mkdir()
        for n in names:
            (src / n).write_bytes(b"fake text")
        out = self.dir / "t.7z"
        subprocess.run([str(SEVEN), "a", *extra, str(out), *names], cwd=src,
                       check=True, capture_output=True)
        return out

    def test_list(self):
        r = checker.check(self.make(["報告.pdf.exe", "a.txt"]))
        self.assertFinding(r, checker.DANGER, "假裝")
        self.assertEqual(len(r.names), 2)

    def test_clean(self):
        self.assertEqual(checker.check(self.make(["a.txt"])).findings, [])

    def test_encrypted_content(self):
        self.assertFinding(checker.check(self.make(["a.txt"], "-psecret")), checker.CAUTION, "密碼")

    def test_encrypted_names(self):
        r = checker.check(self.make(["a.txt"], "-psecret", "-mhe=on"))
        self.assertFinding(r, checker.CAUTION, "密碼")


class SandboxTests(Base):
    def make_wsb(self, name="a & b.zip"):
        src = self.dir / "src"
        src.mkdir(exist_ok=True)
        (src / "別的私人檔案.txt").write_bytes(b"secret")
        target = src / name
        target.write_bytes(b"payload")
        wsb = sandbox.write_wsb(target, out_dir=self.dir / "out")
        return target, wsb, ET.fromstring(wsb.read_bytes())

    def test_only_the_one_file_is_mapped(self):
        target, wsb, root = self.make_wsb()
        folders = root.findall("MappedFolders/MappedFolder")
        self.assertEqual(len(folders), 1)
        host = Path(folders[0].findtext("HostFolder"))
        self.assertEqual(host.parent, (self.dir / "out").resolve())
        self.assertEqual([p.name for p in host.iterdir()], [target.name])
        self.assertEqual((host / target.name).read_bytes(), b"payload")
        self.assertNotIn(host, wsb.parents)
        self.assertEqual(folders[0].findtext("ReadOnly"), "true")

    def test_folder_inside_sandbox_and_logon(self):
        _, wsb, root = self.make_wsb("evil & calc.exe")
        inside = r"C:\Users\WDAGUtilityAccount\Desktop\檢疫區"
        self.assertEqual(root.findtext("MappedFolders/MappedFolder/SandboxFolder"), inside)
        commands = [c.text for c in root.findall("LogonCommand/Command")]
        self.assertEqual(commands, [f'explorer.exe "{inside}"'])
        self.assertNotIn("calc", commands[0])
        self.assertTrue(wsb.read_bytes().startswith(b"<?xml version='1.0' encoding='utf-8'?>"))

    def test_network_and_sharing_stay_off(self):
        root = self.make_wsb()[2]
        for tag in ["Networking", "ClipboardRedirection", "PrinterRedirection",
                    "AudioInput", "VideoInput", "vGPU"]:
            self.assertEqual(root.findtext(tag), "Disable", tag)

    def test_protected_client_and_memory_cap(self):
        root = self.make_wsb()[2]
        # 沙盒視窗本身放在受限容器跑；記憶體設上限
        self.assertEqual(root.findtext("ProtectedClient"), "Enable")
        self.assertEqual(root.findtext("MemoryInMB"), "4096")

    def test_every_run_gets_a_new_folder(self):
        hosts = {self.make_wsb()[2].findtext("MappedFolders/MappedFolder/HostFolder")
                 for _ in range(2)}
        self.assertEqual(len(hosts), 2)

    def test_no_copy_when_sandbox_missing(self):
        target = self.dir / "a.zip"
        target.write_bytes(b"x")
        with mock.patch("dlq.sandbox.SANDBOX_EXE", self.dir / "none.exe"), \
                mock.patch("dlq.sandbox.tempfile.gettempdir", return_value=str(self.dir)):
            with self.assertRaises(FileNotFoundError):
                sandbox.open_in_sandbox(target)
        self.assertFalse((self.dir / "dlq").exists())


class DisguiseTests(Base):
    def office(self, parts):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, data in parts.items():
                z.writestr(name, data)
        return buf.getvalue()

    def wrap(self, name, data):
        return self.zip([name], data=data)

    def test_hidden_macro_inside_zip(self):
        doc = self.office({"word/document.xml": "<x/>", "word/vbaProject.bin": "fake"})
        for name in ["會議記錄.docx", "帳目.xlsx", "簡報.pptx"]:
            with self.subTest(name=name):
                self.assertFinding(checker.check(self.wrap(name, doc)), checker.DANGER, "藏了巨集")

    def test_renamed_macro_part_found_by_content_type(self):
        types = '<Override ContentType="application/vnd.ms-office.vbaProject"/>'
        doc = self.office({"[Content_Types].xml": types, "word/abc.bin": "fake"})
        self.assertFinding(checker.check(self.wrap("a.docx", doc)), checker.DANGER, "藏了巨集")

    def test_hidden_macro_in_file_itself(self):
        path = self.dir / "會議記錄.docx"
        path.write_bytes(self.office({"word/vbaProject.bin": "fake"}))
        self.assertFinding(checker.check(path), checker.DANGER, "藏了巨集")

    def test_clean_office(self):
        doc = self.office({"word/document.xml": "<x/>"})
        self.assertEqual(checker.check(self.wrap("a.docx", doc)).findings, [])

    def test_unreadable_office(self):
        self.assertFinding(checker.check(self.wrap("a.docx", b"not a zip")),
                           checker.CAUTION, "無法檢查內容")

    def test_web_with_script(self):
        cases = {"a.html": b"<script>console.log('test')</script>",
                 "b.svg": b'<svg xmlns="http://www.w3.org/2000/svg" onload="noop()"/>',
                 "c.htm": "<SCRIPT>x()</SCRIPT>".encode("utf-16"),
                 "d.html": b'<a href="javascript:x()">y</a>'}
        for name, data in cases.items():
            with self.subTest(name=name):
                self.assertFinding(checker.check(self.wrap(name, data)), checker.CAUTION, "程式碼")
                path = self.dir / name
                path.write_bytes(data)
                self.assertFinding(checker.check(path), checker.CAUTION, "程式碼")

    def test_plain_web_is_clean(self):
        data = b"<html><body><p>online = yes, script</p></body></html>"
        self.assertEqual(checker.check(self.wrap("a.html", data)).findings, [])

    def test_more_types(self):
        for name in ["a.py", "b.pyw", "c.rdp", "d.xbap", "e.appref-ms"]:
            with self.subTest(name=name):
                self.assertFinding(checker.check(self.zip([name])), checker.DANGER, "執行")
        for name in ["f.one", "g.doc", "h.xls", "i.mht", "j.iqy"]:
            with self.subTest(name=name):
                self.assertFinding(checker.check(self.zip([name])), checker.CAUTION, "")

    def test_shortcut_reason(self):
        self.assertFinding(checker.check(self.zip(["報價單.lnk"])), checker.DANGER, "圖示")

    def test_too_big_is_reported(self):
        with mock.patch("dlq.rules.CONTENT_MAX", 10):
            r = checker.check(self.wrap("a.html", b"x" * 100))
        self.assertFinding(r, checker.CAUTION, "太大")

    def test_7z_cannot_read_content(self):
        path = self.dir / "a.7z"
        path.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\0" * 30)
        entries = [checker.Entry("a.docx"), checker.Entry("b.html"), checker.Entry("c.txt")]
        with mock.patch("dlq.checker._list_7z", return_value=entries):
            r = checker.check(path)
        named = [f.name for f in r.findings if "無法檢查內容" in f.reason]
        self.assertEqual(named, ["a.docx", "b.html"])


class WindowTests(Base):
    def setUp(self):
        super().setUp()
        self.root = real_tk(self)

    def test_button_opens_the_file(self):
        opened = []
        button, _ = ui.build_window(self.root, "x", 2, [Path("a.zip")], opened.append)
        self.assertEqual(button.cget("text"), "用沙盒開啟")
        button.invoke()
        self.assertEqual(opened, [Path("a.zip")])

    def test_button_opens_the_chosen_file(self):
        opened = []
        button, chooser = ui.build_window(
            self.root, "x", 2, [Path("a.zip"), Path("b.zip")], opened.append)
        chooser.current(1)
        button.invoke()
        self.assertEqual(opened, [Path("b.zip")])

    def test_error_is_shown_not_raised(self):
        def fail(_):
            raise FileNotFoundError("沒有沙盒")

        button, _ = ui.build_window(self.root, "x", 2, [Path("a.zip")], fail)
        with mock.patch("dlq.ui.message_box") as box:
            button.invoke()
        self.assertIn("沒有沙盒", box.call_args.args[0])


class CliAndWatchTests(Base):
    def run_cli(self, *args):
        out = io.StringIO()
        with mock.patch("dlq.ui.message_box", side_effect=AssertionError("不該跳視窗")), \
                mock.patch("dlq.ui.result_window", side_effect=AssertionError("不該跳視窗")), \
                contextlib.redirect_stdout(out):
            return cli.main(list(args)), out.getvalue()

    def test_exit_codes(self):
        code, out = self.run_cli("check", str(self.zip(["a.txt"])), "--no-dialog")
        self.assertEqual(code, 0)
        self.assertIn("不代表安全", out)
        self.assertEqual(self.run_cli("check", str(self.zip(["a.exe"])), "--no-dialog")[0], 2)
        self.assertEqual(self.run_cli("check", str(self.dir / "no.zip"), "--no-dialog")[0], 3)

    def test_dialog_called(self):
        path = self.zip(["a.exe"])
        with mock.patch("dlq.ui.result_window") as window, contextlib.redirect_stdout(io.StringIO()):
            cli.main(["check", str(path)])
        window.assert_called_once()
        self.assertEqual(window.call_args.args[2], [path])

    def test_sandbox_command_never_really_launches(self):
        with mock.patch("dlq.sandbox.subprocess.Popen") as popen, \
                mock.patch("dlq.sandbox.SANDBOX_EXE", self.zip([], "fake.exe")), \
                mock.patch("dlq.sandbox.tempfile.gettempdir", return_value=str(self.dir)):
            code, _ = self.run_cli("sandbox", str(self.zip(["a.txt"])), "--no-dialog")
        self.assertEqual(code, 0)
        self.assertTrue(popen.call_args.args[0][1].endswith(".wsb"))

    def test_watch_only_new_and_stable(self):
        self.zip(["a.txt"], "old.zip")
        seen = []
        steps = [
            lambda: self.zip(["a.exe"], "new.zip"),
            lambda: (self.dir / "x.crdownload").write_bytes(b"1"),
            lambda: None,
            lambda: None,
        ]

        def sleep(_):
            if not steps:
                raise KeyboardInterrupt
            steps.pop(0)()

        with contextlib.redirect_stdout(io.StringIO()):
            watch.watch(self.dir, lambda p: seen.append(p.name), interval=0, sleep=sleep)
        self.assertEqual(seen, ["new.zip"])


    def test_watch_checks_existing_files_once(self):
        self.zip(["a.txt"], "old.zip")
        self.zip(["a.exe"], "old2.zip")
        (self.dir / "x.crdownload").write_bytes(b"1")
        existing, seen = [], []
        count = [3]

        def sleep(_):
            count[0] -= 1
            if count[0] < 0:
                raise KeyboardInterrupt

        with contextlib.redirect_stdout(io.StringIO()):
            watch.watch(self.dir, seen.append, interval=0, sleep=sleep,
                        on_existing=lambda ps: existing.append([p.name for p in ps]))
        self.assertEqual(existing, [["old.zip", "old2.zip"]])
        self.assertEqual(seen, [])

    def test_existing_files_share_one_window(self):
        paths = [self.zip(["a.txt"], "乾淨.zip"), self.zip(["a.exe"], "壞的.zip")]
        with mock.patch("dlq.ui.result_window") as window, contextlib.redirect_stdout(io.StringIO()):
            level = cli.check_existing(paths, True)
        window.assert_called_once()
        text, shown_level, targets = window.call_args.args[:3]
        self.assertEqual((level, shown_level), (checker.DANGER, checker.DANGER))
        self.assertIn("乾淨.zip", text)
        self.assertIn("壞的.zip", text)
        self.assertEqual([p.name for p in targets], ["壞的.zip", "乾淨.zip"])

    def test_only_one_watcher_per_folder(self):
        self.assertTrue(watch.claim(self.dir))
        self.assertFalse(watch.claim(self.dir))


class DoubleClickTests(Base):
    def test_no_arguments_opens_home_window(self):
        with mock.patch("dlq.ui.home_window", create=True, return_value=None) as home, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([]), 0)
        home.assert_called_once()

    def test_file_only_is_check(self):
        path = self.zip(["a.exe"])
        with mock.patch("dlq.ui.result_window") as window, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([str(path)]), checker.DANGER)
        self.assertEqual(window.call_args.args[2], [path])

    def test_subcommand_word_is_never_a_file(self):
        (self.dir / "check").write_bytes(b"x")
        cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli.main(["check"])
        finally:
            os.chdir(cwd)

    def test_missing_single_argument_opens_a_window(self):
        with mock.patch("dlq.ui.message_box") as box, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main([str(self.dir / "no.zip")]), 3)
        self.assertIn("no.zip", box.call_args.args[0])

    def test_home_check_button_runs_check(self):
        path = self.zip(["a.exe"])
        with mock.patch("dlq.ui.home_window", side_effect=["check", "check", None]), \
                mock.patch("dlq.ui.ask_file", side_effect=[str(path), ""]), \
                mock.patch("dlq.ui.result_window") as window, \
                contextlib.redirect_stdout(io.StringIO()):
            cli.main([])
        window.assert_called_once()

    def test_home_watch_can_start_twice(self):
        with mock.patch.dict(os.environ, {"DLQ_FOLDER": str(self.dir / "q")}), \
                mock.patch("dlq.ui.home_window", side_effect=["watch", "watch", None]), \
                mock.patch("dlq.ui.WatchWindow") as window, \
                mock.patch("dlq.watch.watch") as loop, \
                mock.patch("dlq.ui.message_box", side_effect=AssertionError("不該說已經在監看")), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.main([])
        self.assertEqual(loop.call_count, 2)
        self.assertIs(loop.call_args.kwargs["sleep"], window.return_value.sleep)
        self.assertEqual(window.return_value.close.call_count, 2)


class HomeWindowTests(Base):
    def setUp(self):
        super().setUp()
        patcher = mock.patch("dlq.ui.build_autostart", create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = real_tk(self)

    def test_three_buttons(self):
        chosen = []
        buttons = ui.build_home(self.root, chosen.append)
        self.assertEqual([b.cget("text") for b in buttons],
                         ["選一個檔案檢查", "開始監看桌面的檢疫區", "說明"])
        buttons[0].invoke()
        buttons[1].invoke()
        self.assertEqual(chosen, ["check", "watch"])
        for b in buttons:
            self.assertTrue(b.bind("<Return>"))
        self.assertTrue(self.root.bind("<Escape>"))

    def test_help_text(self):
        for word in ["不是防毒軟體", "密碼", "https://github.com/owen0055494-code/download-quarantine"]:
            self.assertIn(word, ui.HELP)

    def test_stop_ends_the_watch(self):
        window = ui.WatchWindow(self.dir, root=tkinter.Toplevel(self.root))
        window.sleep(0)
        window.stop()
        with self.assertRaises(KeyboardInterrupt):
            window.sleep(0)
        window.close()

    def test_missing_icon_is_harmless(self):
        ui.set_icon(self.root, self.dir / "none.ico")
        bad = self.dir / "bad.ico"
        bad.write_bytes(b"not an icon")
        ui.set_icon(self.root, bad)

    def test_shipped_icon_loads(self):
        self.assertTrue(ui.ICON.is_file())
        window = mock.Mock()
        ui.set_icon(window)
        window.iconbitmap.assert_called_once_with(str(ui.ICON))


RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"


class FakeRegistry:
    """假的 winreg：測試絕不碰真的登錄檔。只准寫 Run，StartupApproved 只能讀。"""
    HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, REG_BINARY = "HKCU", 2, 1, 3

    def __init__(self):
        self.values = {}
        self.approved = {}

    def OpenKey(self, root, path, reserved=0, access=0):
        assert root == "HKCU" and path in (RUN, APPROVED), path
        assert path == RUN or not access, "StartupApproved 只能唯讀"
        return contextlib.nullcontext(path)

    def CreateKeyEx(self, root, path, reserved=0, access=0):
        assert path == RUN
        return self.OpenKey(root, path, reserved, access)

    def QueryValueEx(self, key, name):
        values = self.values if key == RUN else self.approved
        if name not in values:
            raise FileNotFoundError(name)
        return values[name], self.REG_SZ if key == RUN else self.REG_BINARY

    def SetValueEx(self, key, name, reserved, kind, value):
        assert key == RUN
        self.values[name] = value

    def DeleteValue(self, key, name):
        assert key == RUN
        if name not in self.values:
            raise FileNotFoundError(name)
        del self.values[name]


class AutostartTests(Base):
    def setUp(self):
        super().setUp()
        self.registry = FakeRegistry()
        patcher = mock.patch.dict(sys.modules, {"winreg": self.registry})
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            return cli.main(["autostart", *args]), out.getvalue()

    def test_on_status_off(self):
        self.assertIn("關", self.run_cli("status")[1])
        self.assertEqual(self.run_cli("on")[0], 0)
        self.assertEqual(list(self.registry.values), ["DownloadQuarantine"])
        self.assertIn("開", self.run_cli("status")[1])
        self.assertEqual(self.run_cli("off")[0], 0)
        self.assertEqual(self.registry.values, {})
        self.assertEqual(self.run_cli("off")[0], 0)   # 本來就沒開也不算錯

    def test_command_when_packaged(self):
        exe = r"C:\我的 程式\下載檢疫.exe"
        with mock.patch.object(sys, "frozen", True, create=True), mock.patch.object(sys, "executable", exe):
            self.assertEqual(autostart.command(), f'"{exe}" watch --window --minimized')

    def test_command_from_source(self):
        python = self.dir / "有 空白" / "python.exe"
        python.parent.mkdir()
        python.write_bytes(b"")
        with mock.patch.object(sys, "executable", str(python)):
            self.assertTrue(autostart.command().startswith(f'"{python}" "'))
            python.with_name("pythonw.exe").write_bytes(b"")
            command = autostart.command()
        script = Path(cli.__file__).resolve().parent.parent / "dlq_gui.pyw"
        self.assertEqual(command, f'"{python.with_name("pythonw.exe")}" "{script}" watch --window --minimized')
        self.assertTrue(script.is_file())

    def test_launcher_works_from_any_folder(self):
        script = Path(cli.__file__).resolve().parent.parent / "dlq_gui.pyw"
        path = self.zip(["a.exe"])
        done = subprocess.run([sys.executable, str(script), "check", str(path), "--no-dialog"],
                              cwd=self.dir, capture_output=True)
        self.assertEqual(done.returncode, checker.DANGER, done.stderr)
        self.assertIn("危險".encode(), done.stdout)

    def test_too_long_command_is_refused(self):
        with mock.patch("dlq.autostart.command", return_value="x" * 261):
            code, out = self.run_cli("on")
        self.assertEqual(code, 3)
        self.assertIn("太深", out)
        self.assertEqual(self.registry.values, {})

    def test_legacy_task_is_only_queried(self):
        with mock.patch("dlq.autostart.subprocess.run") as run:
            run.return_value.returncode = 0
            self.assertTrue(autostart.legacy_task())
            run.return_value.returncode = 1
            autostart.legacy_task.cache_clear()
            self.assertFalse(autostart.legacy_task())
            autostart.legacy_task.cache_clear()
        self.assertEqual(run.call_args.args[0][1:], ["/query", "/tn", "DownloadQuarantine_Watch"])

    def test_not_windows(self):
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.dict(sys.modules, {"winreg": None}):
            code, out = self.run_cli("status")
            self.assertIsNone(ui.build_autostart(None))
        self.assertEqual(code, 3)
        self.assertIn("目前只支援 Windows", out)

    def checkbox(self, legacy=False):
        root = real_tk(self)
        with mock.patch("dlq.autostart.legacy_task", return_value=legacy):
            box = ui.build_autostart(root)
        texts = [w.cget("text") for w in root.winfo_children()]
        return box, texts

    def test_checkbox_shows_and_changes_state(self):
        box, texts = self.checkbox()
        self.assertIn("登入 Windows 時自動開始監看桌面的檢疫區", texts)
        self.assertFalse(autostart.enabled())
        box.invoke()
        self.assertTrue(autostart.enabled())
        box.invoke()
        self.assertFalse(autostart.enabled())
        self.registry.values["DownloadQuarantine"] = autostart.command()
        box, _ = self.checkbox()
        self.assertEqual(box.getvar(box.cget("variable")), 1)

    def test_checkbox_failure_goes_back(self):
        box, _ = self.checkbox()
        with mock.patch("dlq.autostart.set_enabled", side_effect=OSError("不給寫")), \
                mock.patch("dlq.ui.message_box") as message:
            box.invoke()
        self.assertIn("不給寫", message.call_args.args[0])
        self.assertEqual(box.getvar(box.cget("variable")), 0)

    def test_old_task_hint(self):
        self.assertTrue(any("register_autostart.ps1 -Remove" in t for t in self.checkbox(True)[1]))
        self.assertFalse(any("register_autostart.ps1" in t for t in self.checkbox(False)[1]))

    def test_second_process_cannot_watch_same_folder(self):
        code = ("import sys; from dlq import watch; print(watch.claim(sys.argv[1]), flush=True); "
                "sys.stdin.read()")
        repo = Path(cli.__file__).resolve().parent.parent
        first = subprocess.Popen([sys.executable, "-c", code, str(self.dir)], cwd=repo,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(first.stdout.readline().strip(), "True")
            with mock.patch("dlq.watch.watch") as loop, contextlib.redirect_stdout(io.StringIO()):
                cli.main(["watch", "--folder", str(self.dir), "--no-dialog"])
            loop.assert_not_called()
        finally:
            first.communicate("", timeout=20)


class FakeTray:
    """假的通知區圖示：記下呼叫，不在真的工作列上放東西。"""

    def __init__(self, tip, icon, works=True):
        self.tip, self.works, self.calls, self.pending = tip, works, [], []

    def show(self):
        self.calls.append("show")
        return self.works

    def hide(self):
        self.calls.append("hide")

    def close(self):
        self.calls.append("close")

    def take(self):
        events, self.pending = self.pending, []
        return events

    def foreground(self, hwnd=None):
        pass

    def exists(self):
        return self.works


class TrayWindowTests(Base):
    def window(self, works=True, **options):
        top = tkinter.Toplevel(real_tk(self))
        fake = lambda tip, icon: FakeTray(tip, icon, works)
        with mock.patch("dlq.ui.TrayIcon", fake, create=True):
            window = ui.WatchWindow(self.dir, root=top, **options)
        return window, top, getattr(window, "tray", None)

    def test_minimized_start_goes_to_tray(self):
        window, top, tray = self.window(minimized=True)
        self.assertEqual(top.state(), "withdrawn")
        self.assertEqual(tray.calls, ["show"])
        self.assertIn("下載檢疫：監看中", tray.tip)
        self.assertIn(str(self.dir), tray.tip)
        window.close()
        self.assertIn("close", tray.calls)

    def test_minimize_then_restore(self):
        window, top, tray = self.window()
        top.deiconify()
        top.iconify()
        window.sleep(0)
        self.assertEqual(top.state(), "withdrawn")
        self.assertEqual(tray.calls, ["show"])
        tray.pending = ["open"]
        window.sleep(0)
        self.assertEqual(top.state(), "normal")
        self.assertEqual(tray.calls, ["show", "hide"])
        window.close()

    def test_menu_has_open_and_stop(self):
        window, top, tray = self.window(minimized=True)
        menu = window.menu
        self.assertEqual([menu.entrycget(i, "label") for i in range(menu.index("end") + 1)],
                         ["開啟視窗", "停止監看"])
        with mock.patch.object(menu, "tk_popup") as popup:
            tray.pending = ["menu"]
            window.sleep(0)
        popup.assert_called_once()
        menu.invoke(1)
        self.assertTrue(window.stopped)
        self.assertIn("hide", tray.calls)
        with self.assertRaises(KeyboardInterrupt):
            window.sleep(0)
        window.close()

    def test_lost_icon_returns_to_taskbar(self):
        window, top, tray = self.window(minimized=True)
        tray.works = False
        tray.pending = ["lost"]
        window.sleep(0)
        self.assertEqual(top.state(), "iconic")
        window.close()

    def test_no_tray_stays_on_taskbar(self):
        window, top, tray = self.window(works=False, minimized=True)
        window.sleep(0)
        window.sleep(0)
        self.assertEqual(top.state(), "iconic")
        self.assertEqual(tray.calls, ["show"])       # 不會每 50 毫秒一直重試
        window.close()


    def test_hidden_window_without_icon_returns_to_taskbar(self):
        window, top, tray = self.window(minimized=True)
        tray.works = False                  # 圖示不知不覺不見了，也沒有任何廣播
        real = time.monotonic
        with mock.patch("time.monotonic", lambda: real() + 6):
            window.sleep(0)
        self.assertEqual(top.state(), "iconic")
        self.assertEqual(tray.calls, ["show", "hide"])
        window.close()

    def test_retry_after_five_seconds(self):
        window, top, tray = self.window(works=False, minimized=True)
        tray.works = True
        window.sleep(0)
        self.assertEqual(top.state(), "iconic")      # 還沒到 5 秒
        real = time.monotonic
        with mock.patch("time.monotonic", lambda: real() + 6):
            window.sleep(0)
        self.assertEqual(top.state(), "withdrawn")
        self.assertEqual(tray.calls, ["show", "show"])
        window.close()

    def test_menu_open_restores(self):
        window, top, tray = self.window(minimized=True)
        window.menu.invoke(0)
        self.assertEqual(top.state(), "normal")
        self.assertEqual(tray.calls, ["show", "hide"])
        window.close()


def fake_api(added, there):
    """假的 Windows 函式：NIM_ADD／NIM_DELETE 回 added，查圖示在不在回 there。"""
    user32, shell32 = mock.Mock(), mock.Mock()
    user32.CreateWindowExW.return_value = 4321
    user32.GetSystemMetrics.return_value = 16
    user32.LoadImageW.return_value = 99
    shell32.Shell_NotifyIconW.return_value = added
    shell32.Shell_NotifyIconGetRect.return_value = 0 if there else -2147467259
    return mock.patch("dlq.tray._api",
                      return_value=(user32, shell32, None, None, 0xC000)), user32, shell32


class TrayIconTests(Base):
    def actions(self, shell32):
        return [c.args[0] for c in shell32.Shell_NotifyIconW.call_args_list]

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_add_says_no_but_icon_is_there(self):
        patch, _, shell32 = fake_api(added=False, there=True)
        with patch:
            from dlq import tray
            icon = tray.TrayIcon("x", ui.ICON)
            self.assertTrue(icon.show())
            icon.close()
        self.assertEqual(self.actions(shell32), [tray.ADD, tray.DELETE])

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_close_always_deletes(self):
        patch, _, shell32 = fake_api(added=False, there=False)
        with patch:
            from dlq import tray
            icon = tray.TrayIcon("x", ui.ICON)
            self.assertFalse(icon.show())
            icon.close()
        self.assertEqual(self.actions(shell32), [tray.ADD, tray.DELETE])

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_allows_taskbar_created_from_lower_privilege(self):
        patch, user32, _ = fake_api(added=True, there=True)
        with patch:
            from dlq import tray
            tray.TrayIcon("x", ui.ICON).close()
        user32.ChangeWindowMessageFilterEx.assert_called_once_with(4321, 0xC000, 1, None)

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_failed_setup_destroys_the_window(self):
        patch, user32, _ = fake_api(added=True, there=True)
        with patch, mock.patch("dlq.tray.clip", side_effect=ValueError), \
                contextlib.redirect_stdout(io.StringIO()):
            from dlq import tray
            icon = tray.TrayIcon("x", ui.ICON)
            self.assertFalse(icon.show())
        user32.DestroyWindow.assert_called_once_with(4321)

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_taskbar_created_adds_even_if_not_marked_shown(self):
        import ctypes
        from dlq import tray
        icon = tray.TrayIcon("下載檢疫：測試", ui.ICON)
        self.addCleanup(icon.close)
        if not icon.show():
            self.skipTest("這個環境沒有工作列")
        icon._notify(tray.DELETE)           # 檔案總管重開：圖示沒了
        icon.shown = False                  # 而且我們記的是「沒放上去」
        user32 = ctypes.WinDLL("user32")
        message = user32.RegisterWindowMessageW("TaskbarCreated")
        user32.SendMessageW(ctypes.c_void_p(icon.hwnd), message, 0, 0)
        self.assertTrue(icon.shown and icon.exists())

    def test_not_windows_or_ctypes_failure_returns_false(self):
        from dlq import tray
        with mock.patch.object(sys, "platform", "linux"):
            icon = tray.TrayIcon("x", ui.ICON)
            self.assertFalse(icon.show())
            icon.hide()
            icon.close()
        with mock.patch("dlq.tray._api", side_effect=OSError("壞了")):
            icon = tray.TrayIcon("x", ui.ICON)
            self.assertFalse(icon.show())
            self.assertEqual(icon.take(), [])
            icon.close()

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_menu_owner_gets_the_foreground(self):
        """右鍵選單的擁有者是 Tk 的選單視窗，它要在前景，點別處選單才收得起來。"""
        import ctypes
        from dlq import tray
        tkinter.Menu(real_tk(self), tearoff=0)
        icon = tray.TrayIcon("x", ui.ICON)
        self.addCleanup(icon.close)
        with mock.patch.object(tray._api()[0], "SetForegroundWindow") as foreground:
            icon.foreground()
        name = ctypes.create_unicode_buffer(64)
        ctypes.WinDLL("user32").GetClassNameW(ctypes.c_void_p(foreground.call_args.args[0]), name, 64)
        self.assertEqual(name.value, "MenuWindowClass")

    def test_tip_is_cut_to_fit(self):
        from dlq import tray
        cut = tray.clip("檢" * 100 + "\U0001F600" * 100)
        self.assertLessEqual(len(cut.encode("utf-16-le")) // 2, 127)

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_real_icon_add_and_remove(self):
        from dlq import tray
        icon = tray.TrayIcon("下載檢疫：測試", ui.ICON)
        self.addCleanup(icon.close)
        if not icon.show():
            self.skipTest("這個環境沒有工作列")
        self.assertTrue(icon.exists())
        icon.hide()
        self.assertFalse(icon.exists())

    @unittest.skipUnless(sys.platform == "win32", "只有 Windows 有通知區")
    def test_taskbar_created_while_icon_still_there(self):
        """主螢幕縮放改變時也會廣播 TaskbarCreated，圖示還在，不能當成不見了。"""
        import ctypes
        from dlq import tray
        icon = tray.TrayIcon("下載檢疫：測試", ui.ICON)
        self.addCleanup(icon.close)
        if not icon.show():
            self.skipTest("這個環境沒有工作列")
        user32 = ctypes.WinDLL("user32")
        message = user32.RegisterWindowMessageW("TaskbarCreated")
        user32.SendMessageW(ctypes.c_void_p(icon.hwnd), message, 0, 0)
        self.assertEqual(icon.take(), [])
        self.assertTrue(icon.shown and icon.exists())


class BeforePackagingTests(Base):
    def quiet(self, argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cli.main(argv)

    def watch_args(self, *extra):
        with mock.patch("dlq.ui.WatchWindow") as window, mock.patch("dlq.watch.watch") as loop:
            self.quiet(["watch", "--folder", str(self.dir), *extra])
        return window, loop

    def test_watch_window_minimized(self):
        window, loop = self.watch_args("--window", "--minimized")
        window.assert_called_once_with(self.dir, minimized=True)
        self.assertIs(loop.call_args.kwargs["sleep"], window.return_value.sleep)

    def test_plain_watch_has_no_window(self):
        window, loop = self.watch_args("--no-dialog")
        window.assert_not_called()
        loop.assert_called_once()

    def test_desktop_comes_from_windows(self):
        env = {"USERPROFILE": str(self.dir)}
        with mock.patch.dict(os.environ, env), mock.patch("dlq.__main__.known_desktop",
                                                           create=True, return_value=r"D:\OneDrive\桌面"):
            os.environ.pop("DLQ_FOLDER", None)
            self.assertEqual(cli.default_folder(), Path(r"D:\OneDrive\桌面") / "檢疫區")
            os.environ["DLQ_FOLDER"] = str(self.dir / "q")
            self.assertEqual(cli.default_folder(), self.dir / "q")

    def test_desktop_falls_back_to_userprofile(self):
        with mock.patch.dict(os.environ, {"USERPROFILE": str(self.dir)}), \
                mock.patch("dlq.__main__.known_desktop", create=True, side_effect=OSError):
            os.environ.pop("DLQ_FOLDER", None)
            self.assertEqual(cli.default_folder(), self.dir / "Desktop" / "檢疫區")

    def test_known_desktop_exists(self):
        self.assertTrue(Path(cli.known_desktop()).is_dir())

    def test_drop_several_files(self):
        paths = [self.zip(["a.txt"], "乾淨.zip"), self.zip(["a.exe"], "壞的.zip")]
        with mock.patch("dlq.ui.result_window") as window:
            self.assertEqual(self.quiet([str(p) for p in paths]), checker.DANGER)
        window.assert_called_once()
        text, _, targets = window.call_args.args[:3]
        self.assertTrue(text.startswith("2 個檔案的檢查結果"), text)
        self.assertEqual([p.name for p in targets], ["壞的.zip", "乾淨.zip"])

    def test_drop_folder(self):
        with mock.patch("dlq.ui.message_box") as box, mock.patch("dlq.ui.result_window") as window:
            self.assertEqual(self.quiet([str(self.dir)]), 3)
        self.assertIn("請拖檔案，不要拖資料夾", box.call_args.args[0])
        window.assert_not_called()

    def test_drop_folder_and_file(self):
        path = self.zip(["a.exe"])
        (self.dir / "sub").mkdir()
        with mock.patch("dlq.ui.message_box") as box, mock.patch("dlq.ui.result_window") as window:
            self.assertEqual(self.quiet([str(self.dir / "sub"), str(path)]), checker.DANGER)
        box.assert_called_once()
        self.assertEqual(window.call_args.args[2], [path])

    def test_result_buttons_are_big_and_take_enter(self):
        root = real_tk(self)
        ui.build_window(root, "x", 2, [Path("a.zip")], print)
        bar = [w for w in root.winfo_children() if w.winfo_class() == "Frame"
               and any(c.winfo_class() == "Button" for c in w.winfo_children())][0]
        buttons = [c for c in bar.winfo_children() if c.winfo_class() == "Button"]
        self.assertEqual(len(buttons), 2)
        for b in buttons:
            self.assertTrue(b.bind("<Return>"), b.cget("text"))
            self.assertGreaterEqual(b.winfo_reqheight(), 44, b.cget("text"))

    def test_dpi_is_set_at_start_and_failure_is_ignored(self):
        with mock.patch("dlq.ui.dpi_aware", create=True) as dpi:
            self.quiet(["check", str(self.zip(["a.txt"])), "--no-dialog"])
        dpi.assert_called_once()
        with mock.patch("ctypes.windll") as windll:
            windll.shcore.SetProcessDpiAwareness.side_effect = OSError
            ui.dpi_aware()

    def test_tk_failure_is_a_skip_not_an_error(self):
        result = unittest.TestResult()
        with mock.patch("tkinter.Tk", side_effect=tkinter.TclError("找不到 tk.tcl")):
            HomeWindowTests("test_shipped_icon_loads").run(result)
        self.assertEqual((len(result.errors), len(result.skipped)), (0, 1))


class ReviewFixTests(Base):
    def setUp(self):
        super().setUp()
        self.registry = FakeRegistry()
        patcher = mock.patch.dict(sys.modules, {"winreg": self.registry})
        patcher.start()
        self.addCleanup(patcher.stop)
        if hasattr(getattr(autostart, "legacy_task", None), "cache_clear"):
            autostart.legacy_task.cache_clear()

    def quiet(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return cli.main(argv), out.getvalue()

    # 1. 自動啟動的真實狀態
    def test_state_on_off_stale(self):
        self.assertEqual(autostart.state(), "off")
        self.registry.values["DownloadQuarantine"] = autostart.command()
        self.assertEqual(autostart.state(), "on")
        self.registry.values["DownloadQuarantine"] = r'"D:\舊位置\dlq.exe" watch'
        self.assertEqual(autostart.state(), "stale")
        self.assertFalse(autostart.enabled())

    def test_state_stale_when_target_is_gone(self):
        self.registry.values["DownloadQuarantine"] = autostart.command()
        with mock.patch("dlq.autostart.LAUNCHER", self.dir / "沒有.pyw"):
            self.registry.values["DownloadQuarantine"] = autostart.command()
            self.assertEqual(autostart.state(), "stale")

    def test_state_disabled_in_task_manager(self):
        self.registry.values["DownloadQuarantine"] = autostart.command()
        for first, expected in [(2, "on"), (6, "on"), (3, "disabled"), (7, "disabled")]:
            with self.subTest(first=first):
                self.registry.approved["DownloadQuarantine"] = bytes([first]) + bytes(11)
                self.assertEqual(autostart.state(), expected)
        self.assertIn("已在工作管理員停用", self.quiet(["autostart", "status"])[1])

    def section(self):
        root = real_tk(self)
        with mock.patch("dlq.autostart.legacy_task", return_value=False):
            box = ui.build_autostart(root)
        labels = lambda: " ".join(w.cget("text") for w in root.winfo_children()
                                  if w.winfo_manager())
        return root, box, labels

    def test_window_says_disabled(self):
        self.registry.values["DownloadQuarantine"] = autostart.command()
        self.registry.approved["DownloadQuarantine"] = bytes([3]) + bytes(11)
        _, box, labels = self.section()
        self.assertEqual(box.getvar(box.cget("variable")), 0)
        self.assertIn("已在工作管理員停用，請到工作管理員「啟動應用程式」重新啟用", labels())
        box.invoke()      # 勾了也還是停用：不能顯示成已開啟
        self.assertEqual(box.getvar(box.cget("variable")), 0)

    def test_window_offers_update_when_stale(self):
        self.registry.values["DownloadQuarantine"] = "old"
        root, box, labels = self.section()
        self.assertIn("自動監看設定已失效", labels())
        [update] = [w for w in root.winfo_children()
                    if w.winfo_class() == "Button" and w.cget("text") == "更新設定"]
        update.invoke()
        self.assertEqual(self.registry.values["DownloadQuarantine"], autostart.command())
        self.assertEqual(box.getvar(box.cget("variable")), 1)
        self.assertNotIn("已失效", labels())

    # 2. 拖放
    def test_drop_lists_what_cannot_be_checked(self):
        good = self.zip(["a.exe"])
        (self.dir / "夾").mkdir()
        args = [str(self.dir / "不見了\u202e.zip"), str(good), str(self.dir / "夾"), ""]
        with mock.patch("dlq.ui.message_box") as box, mock.patch("dlq.ui.result_window") as window:
            self.assertEqual(self.quiet(args)[0], checker.DANGER)
        text = box.call_args.args[0]
        for word in ["找不到", "不見了[隱藏字元].zip", "請拖檔案，不要拖資料夾", "夾", "空的"]:
            self.assertIn(word, text)
        self.assertNotIn("\u202e", text)
        self.assertEqual(window.call_args.args[2], [good])

    def test_drop_with_no_dialog_flag(self):
        good = self.zip(["a.exe"])
        with mock.patch("dlq.ui.message_box", side_effect=AssertionError), \
                mock.patch("dlq.ui.result_window", side_effect=AssertionError):
            for argv in ([str(good), "--no-dialog"], ["--no-dialog", str(good), str(self.dir / "無")]):
                code, out = self.quiet(argv)
                self.assertEqual(code, checker.DANGER, out)
                self.assertIn("假" if False else "危險", out)

    def test_help_still_goes_to_argparse(self):
        with self.assertRaises(SystemExit) as stop:
            self.quiet(["--help"])
        self.assertEqual(stop.exception.code, 0)

    # 3. 例外不能無聲結束
    def watch_fails(self, error):
        with mock.patch("dlq.ui.WatchWindow"), mock.patch("dlq.watch.watch", side_effect=error), \
                mock.patch("dlq.ui.message_box") as box:
            code = self.quiet(["watch", "--window", "--folder", str(self.dir)])[0]
        self.assertEqual(code, 3)
        return box.call_args.args[0]

    def test_watch_window_error_is_shown(self):
        self.assertIn("監看已停止：TclError", self.watch_fails(tkinter.TclError("x")))
        self.assertIn("監看已停止：RuntimeError", self.watch_fails(RuntimeError("x")))

    def test_home_errors_are_shown(self):
        with mock.patch("dlq.ui.home_window", side_effect=["check", None]), \
                mock.patch("dlq.ui.ask_file", side_effect=tkinter.TclError("x")), \
                mock.patch("dlq.ui.message_box") as box:
            self.assertEqual(self.quiet([])[0], 0)
        self.assertIn("TclError", box.call_args.args[0])
        with mock.patch("dlq.ui.home_window", side_effect=tkinter.TclError("x")), \
                mock.patch("dlq.ui.message_box") as box:
            self.assertEqual(self.quiet([])[0], 3)
        self.assertIn("TclError", box.call_args.args[0])

    # 4. 同一輪的新檔合併
    def test_new_files_in_one_round_share_a_window(self):
        steps = [lambda: (self.zip(["a.exe"], "一.zip"), self.zip(["a.txt"], "二.zip")),
                 lambda: None, lambda: None]

        def sleep(_):
            if not steps:
                raise KeyboardInterrupt
            steps.pop(0)()

        with mock.patch("dlq.watch.time.sleep", sleep), mock.patch("dlq.ui.result_window") as window:
            real = watch.watch
            with mock.patch("dlq.watch.watch",
                            lambda *a, **k: real(*a, **{**k, "sleep": sleep})):
                self.quiet(["watch", "--folder", str(self.dir)])
        window.assert_called_once()
        self.assertTrue(window.call_args.args[0].startswith("檢疫區新增的 2 個檔案"))
        self.assertEqual(len(window.call_args.args[2]), 2)

    # 5. 排程查詢只做一次
    def test_legacy_task_is_cached_and_short(self):
        with mock.patch("dlq.autostart.subprocess.run") as run:
            run.return_value.returncode = 1
            autostart.legacy_task()
            autostart.legacy_task()
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["timeout"], 5)
        autostart.legacy_task.cache_clear()
        with mock.patch("dlq.autostart.subprocess.run",
                        side_effect=subprocess.TimeoutExpired("x", 5)):
            self.assertFalse(autostart.legacy_task())
        autostart.legacy_task.cache_clear()

    # 6. 錯誤訊息裡的名稱
    def test_sandbox_error_is_made_visible(self):
        def fail(_):
            raise OSError("壞\u202e檔")

        root = real_tk(self)
        button, _ = ui.build_window(root, "x", 2, [Path("a.zip")], fail)
        with mock.patch("dlq.ui.message_box") as box:
            button.invoke()
        self.assertNotIn("\u202e", box.call_args.args[0])
        with mock.patch("dlq.sandbox.open_in_sandbox", side_effect=OSError("壞\u202e檔")):
            out = self.quiet(["sandbox", str(self.zip(["a.txt"])), "--no-dialog"])[1]
        self.assertNotIn("\u202e", out)

    # 7. 清掉舊的沙盒副本
    def test_old_sandbox_copies_are_removed(self):
        import _winapi
        out = self.dir / "dlq"
        outside = self.dir / "別動"
        outside.mkdir(parents=True)
        (outside / "重要.txt").write_text("x")
        old = time.time() - 2 * 86400

        def make(name, age=old):
            folder = out / name
            folder.mkdir(parents=True)
            (folder / "f").write_bytes(b"x")
            os.utime(folder, (age, age))
            return folder

        stale, fresh, other = make("tmpaaaaaaaa"), make("tmpbbbbbbbb", time.time()), make("我的資料")
        keep = make("tmpcccccccc")
        wsb = out / "tmpaaaaaaaa.wsb"
        wsb.write_text("x")
        os.utime(wsb, (old, old))
        link = out / "tmpdddddddd"
        _winapi.CreateJunction(str(outside), str(link))
        self.addCleanup(lambda: link.exists() and os.rmdir(link))
        os.utime(outside, (old, old))
        with mock.patch("dlq.sandbox.tempfile.gettempdir", return_value=str(self.dir)), \
                mock.patch("dlq.sandbox.SANDBOX_EXE", self.zip([], "fake.exe")), \
                mock.patch("dlq.sandbox.subprocess.Popen"):
            sandbox.open_in_sandbox(keep / "f")      # 正在開的那一份不能先被刪掉
        self.assertFalse(stale.exists())
        self.assertFalse(wsb.exists())
        for path in (fresh, other, keep, outside / "重要.txt"):
            self.assertTrue(path.exists(), path)

    # 8、9. 打包
    def test_packaging_files(self):
        repo = Path(cli.__file__).resolve().parent.parent
        script = (repo / "tools" / "build_exe.ps1").read_text(encoding="utf-8-sig")
        for word in ["--onedir", "--windowed", "--noupx", "assets/icon;assets/icon",
                     "PYINSTALLER_CONFIG_DIR", "Get-FileHash", "THIRD_PARTY_NOTICES.md",
                     "LICENSE", "dlq_gui.pyw"]:
            self.assertIn(word, script)
        ignored = (repo / ".gitignore").read_text(encoding="utf-8").split()
        for word in ["build/", "dist/", "*.spec"]:
            self.assertIn(word, ignored)


class ReleaseFixTests(Base):
    def setUp(self):
        super().setUp()
        self.registry = FakeRegistry()
        patcher = mock.patch.dict(sys.modules, {"winreg": self.registry})
        patcher.start()
        self.addCleanup(patcher.stop)

    section = ReviewFixTests.section
    quiet = ReviewFixTests.quiet

    def buttons(self, root):
        return {w.cget("text"): w for w in root.winfo_children()
                if w.winfo_class() == "Button" and w.winfo_manager()}

    def test_cancel_button_when_disabled_or_stale(self):
        for value, approved in [(autostart.command(), bytes([3]) + bytes(11)), ("old", None)]:
            with self.subTest(value=value):
                self.registry.values["DownloadQuarantine"] = value
                self.registry.approved = {"DownloadQuarantine": approved} if approved else {}
                root, _, labels = self.section()
                self.buttons(root)["取消自動監看"].invoke()
                self.assertEqual(self.registry.values, {})
                self.assertEqual(self.buttons(root), {})
                self.assertNotIn("停用", labels())

    def test_no_cancel_button_when_on_or_off(self):
        self.assertEqual(self.buttons(self.section()[0]), {})
        self.registry.values["DownloadQuarantine"] = autostart.command()
        self.assertEqual(self.buttons(self.section()[0]), {})

    def test_stale_text_when_old_copy_still_exists(self):
        old = self.dir / "舊 位置\u202e"
        old.mkdir()
        exe = old / "dlq.exe"
        exe.write_bytes(b"x")
        self.registry.values["DownloadQuarantine"] = f'"{exe}" watch'
        text = self.section()[2]()
        self.assertIn("自動監看目前指向舊位置的程式", text)
        self.assertIn(checker.visible(str(exe)), text)
        self.assertNotIn("\u202e", text)
        self.assertIn("按「更新設定」改成這一份", text)
        self.assertNotIn("不會啟動", text)

    def test_stale_text_when_files_are_gone(self):
        self.registry.values["DownloadQuarantine"] = f'"{self.dir / "沒有.exe"}" watch'
        text = self.section()[2]()
        self.assertIn("下次登入不會啟動", text)
        self.assertNotIn("舊位置的程式", text)

    def test_approved_value_of_wrong_type_means_enabled(self):
        self.registry.values["DownloadQuarantine"] = autostart.command()
        for value in ["03", 3, None, b""]:
            with self.subTest(value=value):
                self.registry.approved["DownloadQuarantine"] = value
                self.assertEqual(autostart.state(), "on")

    def test_unexpected_errors_do_not_escape(self):
        with mock.patch("dlq.autostart.state", side_effect=TypeError("x")):
            code, out = self.quiet(["autostart", "status"])
            self.assertEqual(code, 3)
            self.assertIn("TypeError", out)
            _, box, _ = self.section()
            self.assertEqual(box.getvar(box.cget("variable")), 0)

    def test_case_difference_is_not_stale(self):
        self.registry.values["DownloadQuarantine"] = autostart.command().swapcase()
        self.assertEqual(autostart.state(), "on")

    def test_both_tcl_and_tk_licenses_are_packed(self):
        repo = Path(cli.__file__).resolve().parent.parent
        script = (repo / "tools" / "build_exe.ps1").read_text(encoding="utf-8-sig")
        for word in [r"tcl\tcl8.6\license.terms", "Tcl-license.terms", "Tk-license.terms"]:
            self.assertIn(word, script)
        self.assertNotIn("TclTk-license.terms", script)
        notices = (repo / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        for word in ["Tcl-license.terms", "Tk-license.terms"]:
            self.assertIn(word, notices)


if __name__ == "__main__":
    unittest.main()
