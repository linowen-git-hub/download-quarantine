import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import tkinter
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from unittest import mock

from dlq import __main__ as cli
from dlq import checker, sandbox, ui, watch

SEVEN = checker.SEVEN_ZIP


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
        self.root = tkinter.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)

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


if __name__ == "__main__":
    unittest.main()
