"""記住使用者選的監看資料夾（%APPDATA%\\download-quarantine\\settings.json）。
讀不到、寫不進去、內容壞掉都不能讓程式掛掉。"""
import json
import os
from pathlib import Path


def config_dir():
    return Path(os.environ.get("APPDATA") or Path.home()) / "download-quarantine"


def _file():
    return config_dir() / "settings.json"


def _folder(text):
    """環境變數或設定檔給的資料夾。不是完整路徑、含引號或空字元的不收。"""
    if isinstance(text, str) and "\0" not in text and '"' not in text and Path(text).is_absolute():
        return Path(text)
    return None


def env_folder():
    text = os.environ.get("DLQ_FOLDER", "")
    if len(text) > 2 and text[0] == text[-1] == '"':     # 檔案總管「複製路徑」會帶引號
        text = text[1:-1]
    return _folder(text)


def write_json(path, data, ensure_ascii=False):
    """先寫暫存檔再換過去。寫不進去回傳 False。"""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        with open(temp, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, ensure_ascii=ensure_ascii))
            f.flush()
            os.fsync(f.fileno())         # 先落到磁碟再換名，斷電也不會換到空檔
        os.replace(temp, path)
    except (OSError, ValueError):
        return False
    return True


def load_folder():
    """使用者選過的資料夾。沒選過或設定檔看不懂回傳 None。"""
    try:
        return _folder(json.loads(_file().read_text(encoding="utf-8-sig"))["folder"])
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return None


def chosen_folder():
    """指定了要監看哪裡：環境變數 DLQ_FOLDER，其次小視窗選過的。都沒有回傳 None。
    畫面和登入自動監看的命令列都用這一個，兩邊才會一致。"""
    return env_folder() or load_folder()


def save_folder(folder):
    """folder=None 表示回到預設的檢疫區。寫不進去回傳 False。"""
    return write_json(_file(), {} if folder is None else {"folder": str(folder)})
