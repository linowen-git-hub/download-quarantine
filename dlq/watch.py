"""用輪詢監看資料夾。只看第一層：新出現的檔案，和新出現的資料夾（整棵掃一次）。"""
import ctypes
import hashlib
import json
import os
import stat
import time
from pathlib import Path

from . import rules, settings

PARTIAL = {".crdownload", ".part", ".partial", ".tmp", ".download"}
LINK_TAG = 0x20000000    # 指向別處的重新剖析點（捷徑連結、連結點）；雲端同步的佔位檔沒有這一位
WATCH_AFTER = 600        # 新資料夾交出去之後，再看這麼久（秒）
MAX_WAIT = 60            # 資料夾一直在變，最多等這麼久就先交出已經穩定的部分
FOLLOW_GAP = 30          # 同一個資料夾的追加結果至少隔這麼久，免得一直跳視窗
MAX_BATCH = 500          # 第一層一輪最多交出這麼多個項目，其餘下一輪
OLD = ("old",)           # 舊版紀錄只有名稱：算看過，簽名下一次看到時補上
LINK = "連結，沒有跟進去"
UNREADABLE = "打不開：權限不足、路徑太長或正在被使用"


def _is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0) & LINK_TAG)


def first_level(folder):
    """監看資料夾第一層的名稱，全部列完。下載中的暫存檔不算。"""
    names = []
    with os.scandir(folder) as entries:
        for entry in entries:
            try:
                is_folder = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_folder = False
            if not is_folder and Path(entry.name).suffix.lower() in PARTIAL:
                continue
            names.append(entry.name)
    return sorted(names)


def _file_signature(st):
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _opens(path):
    try:
        with open(path, "rb"):
            return True
    except OSError:
        return False


def scan_tree(top):
    """整棵看完（不跟著連結走）。回傳（{檔案: 簽名}, 沒檢查的 [(路徑, 原因)]）。"""
    files, missed = {}, []
    limit = rules.MAX_ENTRIES

    def failed(path):
        missed.append((Path(path), UNREADABLE))

    for base, dirs, names in os.walk(top, onerror=lambda e: failed(e.filename or top),
                                     followlinks=False):
        inside = []
        for name in dirs:
            path = os.path.join(base, name)
            try:
                if _is_link(os.lstat(path)):     # os.walk 自己會跟進連結點，要拿掉
                    missed.append((Path(path), LINK))
                else:
                    inside.append(name)
            except OSError:
                failed(path)
        dirs[:] = inside
        for name in names:
            if len(files) >= limit:
                missed.append((Path(top), f"檔案太多，只檢查了前 {limit:,} 個"))
                return files, missed
            path = os.path.join(base, name)
            try:
                st = os.lstat(path)
            except OSError:
                failed(path)
                continue
            if _is_link(st):
                missed.append((Path(path), LINK))
            else:
                files[Path(path)] = _file_signature(st)
    return files, missed


def _signature(path):
    """第一層一個項目現在的樣子。資料夾只認「是不是同一個」，內容另外看。
    空的檔案回傳 None：可能還在下載，先不算看過。"""
    try:
        st = os.lstat(path)
    except OSError:
        return ("error",)
    if _is_link(st):
        return ("link",)
    if stat.S_ISDIR(st.st_mode):
        return ("folder", st.st_ino)
    return ("file", *_file_signature(st)) if st.st_size else None


class _Folder:
    """一個新資料夾：哪些已經交出去檢查過、哪些還在變。"""

    def __init__(self, path, identity):
        self.path, self.identity = path, identity
        self.seen, self.last, self.blocked = {}, {}, set()
        self.told, self.last_missed = set(), set()
        self.since = self.shown = None       # 開始有東西還沒交出去的時間、第一次交出去的時間
        self.latest = None                   # 最近一次交出去的時間

    def step(self, now):
        """看一輪。該交出去時回傳（檔案, 沒檢查的, 交出去之後要呼叫的函式）。"""
        files, missed = scan_tree(self.path)
        changed = [p for p, sig in files.items()
                   if self.seen.get(p) != sig or (p in self.blocked and _opens(p))]
        fresh = [m for m in missed if m not in self.told]
        stable = [p for p in changed if self.last.get(p) == files[p]]   # 兩輪一樣
        settled = [m for m in fresh if m in self.last_missed]
        self.last, self.last_missed = files, set(missed)
        if not changed and not fresh:
            self.since = None
            return None
        if self.since is None:
            self.since = now
        quiet = len(stable) == len(changed) and len(settled) == len(fresh)
        rested = self.latest is None or now - self.latest >= FOLLOW_GAP
        if not (quiet and rested or now - self.since >= MAX_WAIT) or not (stable or settled):
            return None
        ok, bad = [], []
        for path in stable:
            (ok if _opens(path) else bad).append(path)

        def commit():
            self.seen.update((p, files[p]) for p in stable)
            self.told.update(settled)
            self.blocked = (self.blocked - set(ok)) | set(bad)
            self.since, self.latest = None, now
            if self.shown is None:
                self.shown = now

        unreadable = [(p, UNREADABLE) for p in bad if p not in self.blocked]
        return ok, settled + unreadable, commit

    def expired(self, now):
        return self.shown is not None and self.since is None and now - self.shown >= WATCH_AFTER


_claimed = {}   # 資料夾 -> 代碼；握住到程式結束或 release


def _key(folder):
    return hashlib.sha256(str(Path(folder).resolve()).lower().encode()).hexdigest()[:16]


def claim(folder):
    """同一個資料夾只允許一個監看（開機自動和桌面捷徑會重疊）。"""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    key = _key(folder)
    handle = kernel32.CreateMutexW(None, False, f"Local\\dlq-watch-{key}")
    if not handle:
        print(f"沒辦法確認是不是已經有人在監看（錯誤 {ctypes.get_last_error()}），這次不開。")
        return False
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


def _seen_file(folder):
    return settings.config_dir() / f"seen-{_key(folder)}.json"


def load_seen(path):
    """上次看過的第一層項目 {名稱: 簽名}。沒有紀錄或看不懂回傳 None。"""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if "items" not in data:                  # 舊版 {"names": [...]}
            return {name: OLD for name in data["names"]}
        return {name: tuple(signature) for name, signature in data["items"].items()}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None


def save_seen(path, folder, known):
    # ensure_ascii 保持預設：檔名裡有不成對的代理字元也寫得進去
    return settings.write_json(path, {"folder": str(folder), "items": known}, ensure_ascii=True)


def watch(folder, on_new, interval=3, sleep=time.sleep, on_existing=None, on_many=None,
          on_unchecked=None, on_lost=None, on_more=None, on_warn=None, clock=time.monotonic,
          on_growing=None):
    """on_existing：第一次監看這個資料夾時，原有的檔案交給它（沒給就只記下來不檢查）。
    on_more(檔案)：新資料夾交出去之後又多出或改過的檔案。
    on_unchecked(檔案, [(路徑, 原因)])：有沒檢查到的東西時，取代上面幾個。
    on_growing(同上)：這一批有新資料夾的第一個結果，之後可能還會追加；有給就取代上面幾個。
    on_lost(True／False)：監看的資料夾讀不到了／恢復了。on_warn(文字)：要讓使用者知道的問題。"""
    folder = Path(folder)
    names = first_level(folder)
    record = _seen_file(folder)
    known = load_seen(record)
    first = known is None
    known = known or {}
    saved, warned = None if first else dict(known), False
    tracking = {}                      # 名稱 -> _Folder

    def remember():
        nonlocal saved, warned
        if known == saved:
            return
        if save_seen(record, folder, known):
            saved = dict(known)
        elif not warned:
            warned = True
            text = "記不住看過哪些檔案（寫不進設定資料夾），下次啟動可能重查或漏查。"
            print(text)
            if on_warn:
                on_warn(text)

    def deliver(files, missed, check, growing=False):
        if growing and on_growing and (files or missed):
            on_growing(sorted(files), missed)
        elif missed and on_unchecked:
            on_unchecked(sorted(files), missed)
        elif not files:
            return
        elif check:
            check(sorted(files))
        elif len(files) > 1 and on_many:
            on_many(sorted(files))     # 同一批合成一個視窗
        else:
            for path in sorted(files):
                on_new(path)

    def existing():
        """第一次監看：原本就在的東西。"""
        files, missed, seen = [], [], {}
        for name in names:
            path = folder / name
            signature = _signature(path)
            if signature is None:
                continue
            seen[name] = signature     # 原本就在的資料夾（含空的）是舊的，之後不追
            if not on_existing:
                continue
            if signature[0] == "file":
                files.append(path)
            elif signature[0] == "folder":
                found, skipped = scan_tree(path)
                for item in found:
                    if _opens(item):
                        files.append(item)
                    else:
                        skipped.append((item, UNREADABLE))
                missed += skipped
            else:
                missed.append((path, LINK if signature[0] == "link" else UNREADABLE))
        deliver(files, missed, on_existing)
        known.update(seen)             # 交出去了才算看過
        remember()

    print(f"監看中：{folder}（按 Ctrl+C 或關閉這個視窗就停止）")
    pending, lost = {}, False
    try:
        if first:
            existing()
        while True:
            sleep(interval)
            try:
                names = first_level(folder)
            except OSError as e:
                pending = {}
                if not lost:
                    lost = True
                    print(f"讀不到監看的資料夾：{e}")
                    if on_lost:
                        on_lost(True)
                continue
            if lost:
                lost = False
                if on_lost:
                    on_lost(False)
            for name in names:         # 舊版紀錄：補上現在的簽名
                if known.get(name) == OLD:
                    known[name] = _signature(folder / name) or OLD
            now = clock()
            present = set(names)       # 不見的忘掉，同名再出現會重查
            known = {n: s for n, s in known.items() if n in present}
            tracking = {n: t for n, t in tracking.items() if n in present}
            current = {}               # 不是資料夾的項目
            for name in names:
                signature = _signature(folder / name)
                if signature and signature[0] == "folder":
                    if name in tracking and tracking[name].identity != signature:
                        del tracking[name]           # 同名換了一個資料夾
                    if name not in tracking and known.get(name) != signature:
                        tracking[name] = _Folder(folder / name, signature)
                else:
                    tracking.pop(name, None)
                    current[name] = signature
            ready = [n for n, s in current.items()
                     if s and known.get(n) != s and pending.get(n) == s]
            files, missed, commits, again, growing = [], [], [], True, False
            for name in ready[:MAX_BATCH]:
                signature = current[name]
                if signature[0] == "file":
                    files.append(folder / name)
                else:
                    missed.append((folder / name, LINK if signature[0] == "link" else UNREADABLE))
                commits.append(lambda n=name, s=signature: known.update({n: s}))
                again = False
            if len(ready) > MAX_BATCH:
                missed.append((folder, f"一次太多，另外 {len(ready) - MAX_BATCH} 個下一批再檢查"))
            for name, tracked in list(tracking.items()):
                result = tracked.step(now)
                if result:
                    found, skipped, commit = result
                    files += found
                    missed += skipped
                    again = again and tracked.shown is not None
                    growing = growing or tracked.shown is None
                    commits.append(commit)
                elif tracked.expired(now):
                    # 追加期間到了才記成看過：在那之前不管怎麼結束，重啟後整個重查
                    known[name] = tracked.identity
                    del tracking[name]
            if commits:
                deliver(files, missed, on_more if again else None, growing)
                for commit in commits:
                    commit()
            remember()
            pending = current
    except KeyboardInterrupt:
        print("已停止監看。")
