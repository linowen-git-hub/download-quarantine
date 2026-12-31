"""指令入口：python -m dlq（開小視窗）、python -m dlq <檔案>、python -m dlq check|sandbox|watch"""
import argparse
import ctypes
import os
import sys
from pathlib import Path

from . import autostart, checker, sandbox, ui, watch

ERROR = 3


def known_desktop():
    """Windows 實際使用的桌面位置（桌面被 OneDrive 接管時不在 USERPROFILE\\Desktop）。"""
    # FOLDERID_Desktop {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
    guid = (ctypes.c_ubyte * 16).from_buffer_copy(
        bytes.fromhex("3accbfb42cdb4c42b0297fe99a87c641"))
    found = ctypes.c_wchar_p()
    try:
        failed = ctypes.windll.shell32.SHGetKnownFolderPath(
            ctypes.byref(guid), 0, None, ctypes.byref(found))
        if failed or not found.value:
            raise OSError("查不到桌面位置")
        return found.value
    finally:
        ctypes.windll.ole32.CoTaskMemFree(found)


def default_folder():
    if os.environ.get("DLQ_FOLDER"):
        return Path(os.environ["DLQ_FOLDER"])
    try:
        desktop = Path(known_desktop())
    except (OSError, AttributeError):     # AttributeError：不是 Windows
        desktop = Path(os.environ.get("USERPROFILE", Path.home())) / "Desktop"
    return desktop / "檢疫區"


def check_one(path, dialog):
    result = checker.check(path)
    ui.show(checker.report(result), result.level, dialog,
            [Path(path)], sandbox.open_in_sandbox)
    return result.level


def check_existing(paths, dialog, title=None):
    """多個檔案一起檢查、只跳一個視窗（監看啟動時原有的檔案、一次拖進來的檔案）。"""
    results = sorted((checker.check(p) for p in paths), key=lambda r: -r.level)
    level = results[0].level
    text = checker.summary(results, title)
    ui.show(text, level, dialog, [r.path for r in results], sandbox.open_in_sandbox)
    return level


AUTOSTART_TEXT = {"on": "開", "off": "關", "disabled": "已在工作管理員停用",
                  "stale": "設定已失效（請執行 autostart on 更新）"}


def autostart_command(action):
    """autostart on|off|status"""
    if not autostart.supported():
        print("目前只支援 Windows")
        return ERROR
    try:
        if action != "status":
            autostart.set_enabled(action == "on")
        print(f"登入時自動監看：{AUTOSTART_TEXT[autostart.state()]}")
    except OSError as e:
        print(checker.visible(str(e)))
        return ERROR
    except Exception as e:
        print(f"做不到：{type(e).__name__}")
        return ERROR
    return 0


def listing(title, names):
    """提示文字＋最多 10 個名稱（名稱裡騙眼睛的字元換成看得見的標記）。"""
    lines = [title] + [f"　{checker.visible(n) or '（空的名稱）'}" for n in names[:10]]
    if len(names) > 10:
        lines.append(f"　…另外還有 {len(names) - 10} 個")
    return "\n".join(lines)


def check_dropped(names, dialog=True):
    """拖到程式上的東西：檔案照常檢查，其他的列出來。"""
    # os.path 的判斷遇到怪名稱回傳 False，不會丟例外；空字串不能變成目前資料夾
    files = [Path(n) for n in names if n and os.path.isfile(n)]
    folders = [n for n in names if n and os.path.isdir(n)]
    missing = [n for n in names if not n or not os.path.exists(n)]
    problems = []
    if folders:
        problems.append(listing("請拖檔案，不要拖資料夾。", folders))
    if missing:
        problems.append(listing("找不到這些檔案：", missing))
    if problems:
        ui.show("\n\n".join(problems), checker.CAUTION, dialog)
    if not files:
        return ERROR
    if len(files) == 1:
        return check_one(files[0], dialog)
    return check_existing(files, dialog, f"{len(files)} 個檔案的檢查結果")


def check_new(paths, dialog):
    """監看時同一輪出現好幾個新檔案：合成一個視窗。"""
    return check_existing(paths, dialog, f"檢疫區新增的 {len(paths)} 個檔案的檢查結果")


def stopped_by(error):
    """無主控台時例外會讓程式無聲消失，一定要跳視窗說。"""
    ui.message_box(f"監看已停止：{type(error).__name__}", checker.CAUTION)


def watch_with_window(folder=None, interval=3, minimized=False):
    """視窗版的 watch：同一套監看，用視窗上的按鈕停止。出錯回傳 False。"""
    try:
        folder = folder or default_folder()
        folder.mkdir(parents=True, exist_ok=True)
        if not watch.claim(folder):
            ui.show(f"已經在監看「{checker.visible(str(folder))}」了，不用再開一次。\n\n"
                    "請看工作列，或右下角通知區（找不到就按「^」）的「下載檢疫：監看中」，要停止就從那裡停。", checker.OK)
            return True
        try:
            window = ui.WatchWindow(folder, minimized=minimized)

            def unless_stopped(check):
                return lambda found: None if window.stopped is True else check(found, True)

            try:
                watch.watch(folder, unless_stopped(check_one), max(interval, 0.5),
                            sleep=window.sleep,
                            on_existing=lambda ps: check_existing(ps, True),
                            on_many=unless_stopped(check_new))
            finally:
                window.close()
        finally:
            watch.release(folder)
    except Exception as e:          # 包含 TclError
        stopped_by(e)
        return False
    return True


def home():
    """雙擊開啟時的小視窗。做完一件事回到這裡，直到使用者關掉。"""
    while True:
        try:
            choice = ui.home_window()
        except Exception as e:      # 視窗開不起來就不要一直重試
            ui.message_box(f"開不了視窗：{type(e).__name__}", checker.CAUTION)
            return ERROR
        if choice is None:
            return 0
        if choice == "watch":
            watch_with_window()
            continue
        try:
            path = ui.ask_file()
            if path:
                check_one(Path(path), True)
        except Exception as e:
            ui.message_box(f"做不到：{type(e).__name__}", checker.CAUTION)


def main(argv=None):
    ui.dpi_aware()                  # 要在任何視窗出現之前
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--no-dialog", action="store_true", help="只印文字，不跳視窗")
    parser = argparse.ArgumentParser(prog="python -m dlq", description="下載檢疫")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("check", "檢查一個檔案"), ("sandbox", "用 Windows 沙盒開啟")):
        sub.add_parser(name, parents=[common], help=text).add_argument("file")
    w = sub.add_parser("watch", parents=[common], help="監看檢疫資料夾")
    w.add_argument("--folder", type=Path, help="預設：桌面的「檢疫區」，或環境變數 DLQ_FOLDER")
    w.add_argument("--interval", type=float, default=3, help="幾秒掃一次")
    w.add_argument("--window", action="store_true", help="開「監看中」視窗（有停止按鈕）")
    w.add_argument("--minimized", action="store_true", help="搭配 --window：直接收到右下角通知區")
    sub.add_parser("autostart", help="登入 Windows 時自動監看").add_argument(
        "action", choices=("on", "off", "status"))
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv:
        return home()
    # 第一個字不是子指令：當成拖到程式上的路徑，不交給 argparse（無主控台時報錯等於沒反應）
    if argv[0] not in sub.choices and not {"-h", "--help"} & set(argv):
        names = [a for a in argv if a != "--no-dialog"]
        if names:
            return check_dropped(names, "--no-dialog" not in argv)
    args = parser.parse_args(argv)
    if args.command == "autostart":
        return autostart_command(args.action)
    dialog = not args.no_dialog

    if args.command == "watch" and args.window:
        ok = watch_with_window(args.folder, args.interval, args.minimized)
        return 0 if ok else ERROR

    if args.command == "watch":
        folder = args.folder or default_folder()
        folder.mkdir(parents=True, exist_ok=True)
        if not watch.claim(folder):
            ui.show(f"已經在監看「{checker.visible(str(folder))}」了，不用再開一次。",
                    checker.OK, dialog)
            return 0
        watch.watch(folder, lambda p: check_one(p, dialog), max(args.interval, 0.5),
                    on_existing=lambda ps: check_existing(ps, dialog),
                    on_many=lambda ps: check_new(ps, dialog))
        return 0

    path = Path(args.file)
    if not path.is_file():
        ui.show(f"找不到檔案：{checker.visible(str(path))}", checker.CAUTION, dialog)
        return ERROR
    if args.command == "check":
        return check_one(path, dialog)
    try:
        wsb = sandbox.open_in_sandbox(path)
    except (OSError, ValueError) as e:
        ui.show(checker.visible(str(e)), checker.CAUTION, dialog)
        return ERROR
    print(f"已用沙盒開啟（沒有網路、唯讀）。設定檔：{wsb}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
