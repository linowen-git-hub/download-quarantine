"""指令入口：python -m dlq（開小視窗）、python -m dlq <檔案>、python -m dlq check|sandbox|watch"""
import argparse
import ctypes
import dataclasses
import os
import sys
from pathlib import Path
from types import SimpleNamespace

from . import autostart, checker, sandbox, settings, ui, watch

ERROR = 3


def known_folder(guid_hex):
    """Windows 實際使用的桌面、下載等位置（可能被搬到別的磁碟或 OneDrive）。"""
    guid = (ctypes.c_ubyte * 16).from_buffer_copy(bytes.fromhex(guid_hex))
    found = ctypes.c_wchar_p()
    try:
        failed = ctypes.windll.shell32.SHGetKnownFolderPath(
            ctypes.byref(guid), 0, None, ctypes.byref(found))
        if failed or not found.value:
            raise OSError("查不到資料夾位置")
        return found.value
    finally:
        ctypes.windll.ole32.CoTaskMemFree(found)


def known_desktop():
    # FOLDERID_Desktop {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
    return known_folder("3accbfb42cdb4c42b0297fe99a87c641")


def _user_folder(ask, name):
    try:
        return Path(ask())
    except (OSError, AttributeError):     # AttributeError：不是 Windows
        return Path(os.environ.get("USERPROFILE", Path.home())) / name


def downloads_folder():
    # FOLDERID_Downloads {374DE290-123F-4565-9164-39C4925E467B}
    return _user_folder(lambda: known_folder("90e24d373f126545916439c4925e467b"), "Downloads")


def quarantine_folder():
    return _user_folder(known_desktop, "Desktop") / "檢疫區"


def default_folder():
    """環境變數 DLQ_FOLDER、使用者在小視窗選過的資料夾、桌面的檢疫區，依序。"""
    return settings.chosen_folder() or quarantine_folder()


def is_downloads(folder):
    same = lambda p: os.path.normcase(os.path.abspath(p))
    return same(folder) == same(downloads_folder())


def display_name(folder):
    """畫面上怎麼稱呼這個資料夾（下載資料夾在磁碟上叫 Downloads）。"""
    return "下載" if is_downloads(folder) else folder.name or str(folder)


def relative(result, base):
    """結果裡的檔名改成相對於監看資料夾的路徑。"""
    if base is None:
        return result
    try:
        name = os.path.relpath(result.path, Path(base).resolve())
    except ValueError:                    # 不同磁碟
        return result
    return dataclasses.replace(result, path=SimpleNamespace(name=name))


def show_results(text, level, dialog, targets, base):
    extra = {} if base is None else {"base": Path(base).resolve()}
    ui.show(text, level, dialog, targets, sandbox.open_in_sandbox, **extra)


def check_one(path, dialog, base=None, note=""):
    result = checker.check(path)
    show_results(note + checker.report(relative(result, base)), result.level, dialog,
                 [Path(path)], base)
    return result.level


def check_existing(paths, dialog, title=None, base=None, note=""):
    """多個檔案一起檢查、只跳一個視窗（監看啟動時原有的檔案、一次拖進來的檔案）。"""
    results = sorted((checker.check(p) for p in paths), key=lambda r: -r.level)
    level = results[0].level
    text = note + checker.summary([relative(r, base) for r in results], title)
    show_results(text, level, dialog, [r.path for r in results], base)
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


def check_new(paths, dialog, folder, note=""):
    """監看時同一輪出現好幾個新檔案：合成一個視窗。"""
    title = f"{display_name(folder)}新增的 {len(paths)} 個檔案的檢查結果"
    return check_existing(paths, dialog, title, folder, note)


SCOPE = ("只檢查監看資料夾裡新出現的檔案和新資料夾（例如新下載的壓縮檔、解壓出來的資料夾）；"
         "放進原本就有的子資料夾裡的不檢查。")
SKIPPED = "第一次監看「下載」：原本就有的檔案不會檢查，只檢查之後新增的。"
GROWING = "新資料夾可能還在解壓：10 分鐘內多出來或改過的檔案會再追加檢查。"
LOST = "監看的資料夾讀不到，現在沒有在監看。"
BACK = "監看的資料夾恢復了，已經繼續監看。"


def watcher(folder, dialog, guard=lambda check: check):
    """watch.watch 要用的回呼。guard 用來在按下停止後不再跳結果。"""
    def one(path):
        check_one(path, dialog, folder)

    def many(paths):
        check_new(paths, dialog, folder)

    def existing(paths):
        check_existing(paths, dialog, f"{display_name(folder)}原有 {len(paths)} 個檔案的檢查結果",
                       folder)

    def unchecked(paths, missed, before=()):
        notes = list(before)
        if missed:
            notes.append(listing("這些沒有檢查到：", [f"{os.path.relpath(path, folder)}（{why}）"
                                                      for path, why in missed]))
        note = "\n\n".join(notes)
        if not paths:
            ui.show(note, checker.CAUTION, dialog)
        elif len(paths) == 1:
            check_one(paths[0], dialog, folder, note + "\n\n")
        else:
            check_new(paths, dialog, folder, note + "\n\n")

    def growing(paths, missed):
        unchecked(paths, missed, [GROWING])

    def more(paths):
        check_existing(paths, dialog, f"{display_name(folder)}追加的 {len(paths)} 個檔案的檢查結果",
                       folder)

    def warn(text):
        ui.show(text, checker.CAUTION, dialog)

    def lost(gone):
        ui.show(f"{LOST if gone else BACK}\n\n{checker.visible(str(folder))}",
                checker.CAUTION if gone else checker.OK, dialog)

    print(SCOPE)
    skip = is_downloads(folder)          # 下載資料夾舊檔太多，全查一遍不實際
    if skip and watch.load_seen(watch._seen_file(folder)) is None:
        print(SKIPPED)
    return {"on_new": guard(one), "on_many": guard(many), "on_unchecked": guard(unchecked),
            "on_growing": guard(growing), "on_more": guard(more), "on_warn": guard(warn),
            "on_lost": guard(lost), "on_existing": None if skip else guard(existing)}


def stopped_by(error):
    """無主控台時例外會讓程式無聲消失，一定要跳視窗說。"""
    ui.message_box(f"監看已停止：{type(error).__name__}", checker.CAUTION)


def watch_with_window(folder=None, interval=3, minimized=False):
    """視窗版的 watch：同一套監看，用視窗上的按鈕停止。出錯回傳 False。"""
    try:
        folder = folder or default_folder()
        folder.mkdir(parents=True, exist_ok=True)
        if not watch.claim(folder):
            ui.show(f"已經在監看「{checker.visible(str(folder))}」了（或系統不讓程式確認），不用再開一次。\n\n"
                    "請看工作列，或右下角通知區（找不到就按「^」）的「下載檢疫：監看中」，要停止就從那裡停。", checker.OK)
            return True
        try:
            first = is_downloads(folder) and watch.load_seen(watch._seen_file(folder)) is None
            window = ui.WatchWindow(folder, minimized=minimized,
                                    **({"note": SKIPPED} if first else {}))

            def unless_stopped(check):
                def run(*found):
                    if window.stopped is True:
                        raise KeyboardInterrupt      # 沒給使用者看到，不能記成看過
                    check(*found)
                return run

            callbacks = watcher(folder, True, unless_stopped)
            tell = callbacks["on_lost"]
            callbacks["on_lost"] = lambda gone: (window.status(gone), tell(gone))
            try:
                watch.watch(folder, interval=max(interval, 0.5), sleep=window.sleep, **callbacks)
            finally:
                window.close()
        finally:
            watch.release(folder)
    except Exception as e:          # 包含 TclError
        stopped_by(e)
        return False
    return True


def set_folder(folder):
    """記住要監看的資料夾；原本有開登入自動監看的話，一起改指到新資料夾。"""
    if settings.env_folder():
        ui.message_box("監看資料夾已經用環境變數 DLQ_FOLDER 指定了，要先移除它才能在這裡改。",
                       checker.CAUTION)
        return
    try:
        registered = autostart.supported() and autostart.state() in ("on", "disabled")
    except Exception:
        registered = False
    if not settings.save_folder(folder):
        ui.message_box("記不住這個選擇（設定檔寫不進去），監看資料夾沒有改變。", checker.CAUTION)
        return
    if registered:
        try:
            autostart.set_enabled(True)
        except Exception as e:
            ui.message_box(f"登入時自動監看沒有改成新資料夾：{checker.visible(str(e))}", checker.CAUTION)


def home():
    """雙擊開啟時的小視窗。做完一件事回到這裡，直到使用者關掉。"""
    while True:
        try:
            folder = default_folder()
            choice = ui.home_window(folder, display_name(folder))
        except Exception as e:      # 視窗開不起來就不要一直重試
            ui.message_box(f"開不了視窗：{type(e).__name__}", checker.CAUTION)
            return ERROR
        if choice is None:
            return 0
        if choice == "watch":
            watch_with_window()
            continue
        try:
            if choice == "pick":
                picked = ui.ask_folder(default_folder())
                if picked:
                    set_folder(Path(picked))
                continue
            if choice in ("downloads", "quarantine"):
                set_folder(downloads_folder() if choice == "downloads" else None)
                continue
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
    w.add_argument("--folder", type=Path, help="預設：環境變數 DLQ_FOLDER、小視窗選過的資料夾、桌面的「檢疫區」")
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
        watch.watch(folder, interval=max(args.interval, 0.5), **watcher(folder, dialog))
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
