"""用輪詢監看檢疫資料夾。"""
import ctypes
import hashlib
import time
from pathlib import Path

PARTIAL = {".crdownload", ".part", ".partial", ".tmp", ".download"}


def snapshot(folder):
    files = {}
    for p in Path(folder).iterdir():
        try:
            if p.is_file() and p.suffix.lower() not in PARTIAL and p.name.lower() != "desktop.ini":
                st = p.stat()
                files[p] = (st.st_size, st.st_mtime_ns)
        except OSError:
            pass
    return files


_claimed = {}   # 資料夾 -> 代碼；握住到程式結束或 release


def _key(folder):
    return hashlib.sha256(str(Path(folder).resolve()).lower().encode()).hexdigest()[:16]


def claim(folder):
    """同一個資料夾只允許一個監看（開機自動和桌面捷徑會重疊）。"""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    key = _key(folder)
    handle = kernel32.CreateMutexW(None, False, f"Local\\dlq-watch-{key}")
    if ctypes.get_last_error() == 183:   # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return False
    _claimed[key] = handle
    return True


def release(folder):
    """停止監看後放掉，同一個程式裡才能再開一次。"""
    handle = _claimed.pop(_key(folder), None)
    if handle:
        ctypes.WinDLL("kernel32").CloseHandle(ctypes.c_void_p(handle))


def watch(folder, on_new, interval=3, sleep=time.sleep, on_existing=None, on_many=None):
    done = snapshot(folder)          # 啟動前就在的檔案
    print(f"監看中：{folder}（按 Ctrl+C 或關閉這個視窗就停止）")
    previous = {}
    try:
        if done and on_existing:
            on_existing(sorted(done))    # 一次交出去，結果合成一個視窗
        while True:
            sleep(interval)
            try:
                current = snapshot(folder)
            except OSError as e:
                print(f"暫時讀不到資料夾：{e}")
                continue
            # 連續兩次大小與時間都沒變，才算複製完成
            ready = [p for p, sig in current.items()
                     if done.get(p) != sig and previous.get(p) == sig]
            done.update((p, current[p]) for p in ready)
            if len(ready) > 1 and on_many:
                on_many(sorted(ready))     # 同一輪的合成一個視窗
            else:
                for path in ready:
                    on_new(path)
            done = {p: s for p, s in done.items() if p in current}
            previous = current
    except KeyboardInterrupt:
        print("已停止監看。")
