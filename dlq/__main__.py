"""指令入口：python -m dlq check|sandbox|watch"""
import argparse
import os
import sys
from pathlib import Path

from . import checker, sandbox, ui, watch

ERROR = 3


def default_folder():
    return Path(os.environ.get("DLQ_FOLDER") or
                Path(os.environ.get("USERPROFILE", Path.home())) / "Desktop" / "檢疫區")


def check_one(path, dialog):
    result = checker.check(path)
    ui.show(checker.report(result), result.level, dialog,
            [Path(path)], sandbox.open_in_sandbox)
    return result.level


def check_existing(paths, dialog):
    """監看啟動時，資料夾裡原有的檔案一起檢查、只跳一個視窗。"""
    results = sorted((checker.check(p) for p in paths), key=lambda r: -r.level)
    level = results[0].level
    text = checker.summary(results)
    ui.show(text, level, dialog, [r.path for r in results], sandbox.open_in_sandbox)
    return level


def main(argv=None):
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
    args = parser.parse_args(argv)
    dialog = not args.no_dialog

    if args.command == "watch":
        folder = args.folder or default_folder()
        folder.mkdir(parents=True, exist_ok=True)
        if not watch.claim(folder):
            ui.show(f"已經在監看「{folder}」了，不用再開一次。", checker.OK, dialog)
            return 0
        watch.watch(folder, lambda p: check_one(p, dialog), max(args.interval, 0.5),
                    on_existing=lambda ps: check_existing(ps, dialog))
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
        ui.show(str(e), checker.CAUTION, dialog)
        return ERROR
    print(f"已用沙盒開啟（沒有網路、唯讀）。設定檔：{wsb}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
