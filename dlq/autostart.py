"""登入 Windows 時自動監看：寫目前使用者的 Run 機碼，不需要系統管理員。
使用者也能在工作管理員的「啟動應用程式」關掉。"""
import functools
import os
import re
import subprocess
import sys
from pathlib import Path

from . import settings

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE = "DownloadQuarantine"
# 工作管理員把「停用」記在這裡；只讀不寫
APPROVED_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
OLD_TASK = "DownloadQuarantine_Watch"      # tools/register_autostart.ps1 建的排程
ARGS = "watch --window --minimized"        # 開監看視窗（有停止鈕），收在通知區
LIMIT = 260                                # Run 機碼的指令太長會被 Windows 忽略
LAUNCHER = Path(__file__).resolve().parent.parent / "dlq_gui.pyw"


def supported():
    return sys.platform == "win32"


def _targets():
    """指令會用到的檔案。沒打包時是（python, 啟動檔）。"""
    if getattr(sys, "frozen", False):
        return [Path(sys.executable)]
    python = Path(sys.executable)
    windowless = python.with_name("pythonw.exe")   # 沒有黑色視窗
    # 用啟動檔的絕對路徑，登入時在哪個資料夾執行都找得到 dlq
    return [windowless if windowless.is_file() else python, LAUNCHER]


def _program():
    return " ".join([f'"{path}"' for path in _targets()] + [ARGS])


def command():
    """登入時要執行的指令。路徑一律加引號（可能有空白或中文）。"""
    folder = settings.chosen_folder()
    if folder is None:                   # 沒選過：不帶 --folder，執行時用預設的檢疫區
        return _program()
    text = os.path.abspath(folder)
    if text.endswith("\\"):              # D:\ 這種：結尾反斜線會把引號吃掉，要寫兩個
        text += "\\"
    return f'{_program()} --folder "{text}"'


def _read(path):
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            return winreg.QueryValueEx(key, VALUE)[0]
    except FileNotFoundError:
        return None


def state():
    """"off" 沒設定；"on" 下次登入會啟動；"disabled" 在工作管理員被停用；
    "stale" 設定指向別的地方（程式搬過家）或檔案不見了。"""
    line = _read(RUN_KEY)
    if line is None:
        return "off"
    # Windows 路徑不分大小寫。沒帶 --folder 的舊登記執行時會讀設定檔，一樣有效
    valid = {os.path.normcase(command()), os.path.normcase(_program())}
    if (not isinstance(line, str) or os.path.normcase(line) not in valid
            or not all(Path(p).is_file() for p in _targets())):
        return "stale"
    approved = _read(APPROVED_KEY)
    # 第一個位元組偶數是啟用、奇數（例如 0x03）是停用
    # 不是二進位值就看不懂，當成啟用
    if isinstance(approved, bytes) and approved and approved[0] % 2:
        return "disabled"
    return "on"


def enabled():
    return state() == "on"


def other_folder():
    """程式位置沒錯，只是登記的監看資料夾和現在選的不一樣。"""
    line = _read(RUN_KEY)
    return (isinstance(line, str) and all(Path(p).is_file() for p in _targets())
            and os.path.normcase(line).startswith(os.path.normcase(_program() + " --folder ")))


def old_target():
    """目前設定指向、而且檔案都還在的程式（最後一個加引號的路徑）。檔案不見了回傳 None。"""
    line = _read(RUN_KEY)
    program = line.split(" --folder ")[0] if isinstance(line, str) else ""
    paths = re.findall(r'"([^"]+)"', program)
    if paths and all(os.path.isfile(p) for p in paths):
        return paths[-1]
    return None


def set_enabled(on):
    import winreg

    if on:
        line = command()
        if len(line) > LIMIT:
            raise OSError("程式或監看資料夾的路徑太深，Windows 不接受。請移到比較淺的地方（例如 C:\\dlq）再試。")
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, VALUE, 0, winreg.REG_SZ, line)
        return
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, VALUE)
    except FileNotFoundError:
        pass                                   # 本來就沒開


@functools.lru_cache(maxsize=None)          # 每次開首頁都查會卡畫面，一個程式只查一次
def legacy_task():
    """有沒有舊版腳本註冊的排程。只查詢，不修改；查不到就當沒有。"""
    schtasks = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "schtasks.exe"
    try:
        return subprocess.run([str(schtasks), "/query", "/tn", OLD_TASK], capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                              ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
