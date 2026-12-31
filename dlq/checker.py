"""檢查邏輯。不解壓到硬碟、不執行；網頁與 Office 檔只在記憶體裡讀內容。"""
import io
import re
import subprocess
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from . import rules

OK, CAUTION, DANGER = 0, 1, 2
LEVEL_NAME = {CAUTION: "注意", DANGER: "危險"}
NESTED_REASON = "壓縮檔裡面又包了壓縮檔，裡面那層沒有檢查"
PROGRAM_ADVICE = (
    "這個壓縮檔裡有程式，本工具無法判斷它是不是正常軟體。"
    "如果是別人傳來的，或是別人（客服、IT 部門、銀行、廠商）叫你去下載安裝的"
    "——不管說是發票、文件、會議軟體還是更新程式——"
    "都直接刪掉，用你原本就有的電話號碼打給對方確認，不要用訊息裡給的號碼。"
    "只有你自己本來就打算裝這個軟體，而且是從書籤或你本來就知道的官方網址下載的，"
    "才考慮使用；不要從搜尋結果點進去下載，有沒有標「贊助」都一樣。"
    "安裝時出現「不明的發行者」就取消；發行者顯示正確也不代表安全。"
    "不確定，就刪掉。")
SEVEN_ZIP = Path(r"C:\Program Files\7-Zip\7z.exe")
# 網頁裡會讓瀏覽器跑程式的寫法
SCRIPT = re.compile(
    rb"<\s*(?:[\w-]+:)?script\b|javascript\s*:|http-equiv\s*=\s*[\"']?refresh|"
    rb"[\s/\"']on(?:load|error|click|dblclick|mouse\w+|key\w+|focus\w*|blur|begin|toggle|"
    rb"pointer\w+|animation\w+|submit|input|change)\s*=", re.I)


@dataclass(frozen=True)
class Finding:
    level: int
    reason: str
    name: str = ""
    executable: str = ""          # 原因是「副檔名本身可以執行」時，記那個副檔名


@dataclass
class Result:
    path: Path
    findings: list = field(default_factory=list)
    names: list = field(default_factory=list)
    listed: bool = False          # 是否真的讀到壓縮檔清單

    @property
    def level(self):
        return max((f.level for f in self.findings), default=OK)

    def add(self, level, reason, name="", executable=""):
        self.findings.append(Finding(level, reason, name, executable))


@dataclass
class Entry:
    name: str
    size: int = 0
    is_dir: bool = False
    encrypted: bool = False


def _hidden(ch):
    return ch in rules.BIDI or ch in rules.INVISIBLE or unicodedata.category(ch) == "Cc"


def _hidden_positions(text):
    """看不見、會騙眼睛的字元在第幾個位置。"""
    found = {i for i, c in enumerate(text) if _hidden(c)}
    for m in re.finditer("[%s]+" % "".join(sorted(rules.SELECTORS)), text):
        before, after = text[:m.start()][-1:], text[m.end():][:1]
        base = re.split(r"[\\/]", text[:m.start()])[-1]     # 同一段檔名裡，選擇符之前的部分
        in_ext = "." in base and not re.search(r"[\\/.]", text[m.end():])
        emoji = before and (unicodedata.category(before)[0] == "S" or before in rules.EMOJI_NOT_SYMBOL)
        if before == "." or ((after == "." or in_ext) and not emoji):
            found.update(range(*m.span()))
    return found


def visible(text):
    """顯示用：把會騙眼睛的字元換成看得見的標記。"""
    hidden = _hidden_positions(text)
    text = "".join("[隱藏字元]" if i in hidden else c for i, c in enumerate(text))
    return re.sub(r"\s{%d,}" % rules.PADDING_RUN, "[大量空白]", text)


def _ext(name):
    # Windows 會忽略檔名結尾的點和空白：a.exe. 實際上就是 a.exe
    name = name.rstrip(" .")
    return name.rsplit(".", 1)[1].strip().lower() if "." in name else ""


def check_name(result, full, is_dir=False, inside=True):
    """只看名稱就能判斷的事。inside=False 代表是使用者給的檔案本身。"""
    norm = full.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    base = parts[-1] if parts else ""
    if any(c in rules.BIDI for c in full):
        result.add(DANGER, "檔名藏了改變文字方向的字元，你看到的副檔名是假的", full)
    elif _hidden_positions(full):
        result.add(CAUTION, "檔名裡有看不見的字元", full)
    if inside:
        if norm.startswith("/") or re.match(r"[A-Za-z]:", norm) or \
                any(p.rstrip(" ") == ".." for p in parts):
            result.add(DANGER, "解壓時可能把檔案放到你選的資料夾以外的地方", full)
        low = [p.lower().rstrip(" .") for p in parts]
        if "start menu" in low and "startup" in low:
            result.add(DANGER, "想把檔案放進開機自動執行的位置", full)
        elif "appdata" in low or "startup" in low:
            result.add(CAUTION, "路徑指向系統設定或開機啟動用的資料夾名稱", full)
        if any(":" in p for p in parts[1:]) or (parts and ":" in parts[0][2:]):
            result.add(CAUTION, "檔名含有冒號，可能藏了額外資料", full)
    if is_dir:
        return
    ext = _ext(base)
    executable = ext in rules.EXECUTABLE
    if executable:
        result.add(DANGER, rules.EXECUTABLE_REASON.get(
            ext, f"這是可以執行的檔案（.{ext}），點兩下就可能中毒"), full, ext)
        stem = base.rstrip(" .").rsplit(".", 1)[0]
        if _ext(stem) in rules.DECOY:
            result.add(DANGER, f"假裝成 .{_ext(stem)} 檔案，其實是 .{ext}", full)
    elif ext in rules.MACRO:
        result.add(CAUTION, f"Office 檔案（.{ext}）可能帶有巨集程式", full)
    elif ext in rules.RISKY:
        result.add(CAUTION, rules.RISKY[ext], full)
    if inside and ext in rules.ARCHIVE:
        result.add(CAUTION, NESTED_REASON, full)
    run = longest = 0
    for c in base:
        run = run + 1 if c.isspace() or c in rules.INVISIBLE or c in rules.SELECTORS else 0
        longest = max(longest, run)
    if longest >= rules.PADDING_RUN and "." in base:
        result.add(DANGER if executable else CAUTION, "檔名塞了大量空白，想把真正的副檔名推到看不見", full)


def _zip_name(info):
    if info.flag_bits & 0x800:
        return info.orig_filename
    # 舊版壓縮軟體沒標 UTF-8：繁中電腦多半是 Big5。用 orig_filename 是因為
    # zipfile 在 Windows 會把 Big5 第二位元組的反斜線改成斜線。
    raw = info.orig_filename.encode("cp437", "replace")
    for codec in ("utf-8", "cp950"):
        try:
            return raw.decode(codec)
        except UnicodeDecodeError:
            pass
    return info.orig_filename


def _list_zip(path):
    with zipfile.ZipFile(path) as z:
        return [Entry(n, i.file_size, n.endswith(("/", "\\")), bool(i.flag_bits & 1))
                for i in z.infolist() for n in [_zip_name(i)]]


class CannotList(Exception):
    pass


class Encrypted(Exception):
    pass


def _list_7z(path, seven_zip):
    if not Path(seven_zip).exists():
        raise CannotList("這台電腦沒有安裝 7-Zip")
    # l = 只列清單。給一個假密碼，避免 7z 停下來等人輸入
    proc = subprocess.run(
        [str(seven_zip), "l", "-slt", "-sccUTF-8", "-p__dlq_no_password__", "--", str(path)],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    out = proc.stdout.decode("utf-8", "replace")
    if proc.returncode != 0:
        err = out + proc.stderr.decode("utf-8", "replace")
        if re.search(r"encrypted archive|wrong password", err, re.I):
            raise Encrypted
        raise CannotList("檔案可能損壞或不完整")
    _, sep, body = out.replace("\r\n", "\n").partition("\n----------\n")
    if not sep:
        raise CannotList("看不懂 7-Zip 的輸出")
    entries = []
    for block in body.split("\n\n"):
        info = dict(line.split(" = ", 1) for line in block.split("\n") if " = " in line)
        if "Path" not in info:
            continue
        size = info.get("Size", "")
        entries.append(Entry(
            info["Path"], int(size) if size.isdigit() else 0,
            info.get("Folder") == "+" or info.get("Attributes", "").startswith("D"),
            info.get("Encrypted") == "+"))
    return entries


def _kind(path):
    """依檔案開頭判斷格式，不相信副檔名。"""
    with open(path, "rb") as f:
        head = f.read(8)
    if head.startswith((b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")):
        return "7z"
    if zipfile.is_zipfile(path):
        return "zip"
    return None


def _has_macro(data):
    """Office 檔（zip 結構）裡有沒有巨集。只讀不執行；打不開會丟例外。"""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if any(n.lower().rsplit("/", 1)[-1] == "vbaproject.bin" for n in z.namelist()):
            return True
        if "[Content_Types].xml" in z.namelist():
            with z.open("[Content_Types].xml") as f:
                return b"vbaproject" in f.read(rules.CONTENT_MAX).lower()
    return False


def _macro_finding(result, ext, name):
    if ext not in rules.MACRO:   # .docm 這類已經依副檔名提醒過
        result.add(DANGER, "副檔名看起來沒有巨集，裡面卻藏了巨集程式", name)


def _check_content(result, ext, data, name):
    if ext in rules.WEB:
        # 拿掉 0 位元組，UTF-16 存的網頁才比對得到
        if SCRIPT.search(data.replace(b"\0", b"")):
            result.add(CAUTION, "網頁或圖片裡有程式碼，用瀏覽器打開就會執行", name)
    elif _has_macro(data):
        _macro_finding(result, ext, name)


def _inspect(result, ext, name, opener, budget):
    """讀一個檔案的內容（有大小上限）。回傳剩下的額度。"""
    limit = min(rules.CONTENT_MAX, budget)
    try:
        with opener() as f:
            data = f.read(limit + 1)
        if len(data) > limit:
            result.add(CAUTION, "檔案太大，內容沒有完整檢查", name)
            if ext not in rules.WEB:
                return budget - limit
            data = data[:limit]
        _check_content(result, ext, data, name)
    except Exception:  # 加密、損壞、格式不對：不能當作沒問題
        result.add(CAUTION, "無法檢查內容（可能有密碼、損壞，或格式和副檔名不符）", name)
        return budget
    return budget - len(data)


def _inspect_entries(result, path, kind, entries):
    wanted = [(i, e, _ext(e.name.replace("\\", "/").rsplit("/", 1)[-1]))
              for i, e in enumerate(entries[:rules.MAX_ENTRIES]) if not e.is_dir]
    wanted = [w for w in wanted if w[2] in rules.WEB or w[2] in rules.OOXML]
    if not wanted:
        return
    if kind != "zip":
        for _, e, _ext_name in wanted:
            result.add(CAUTION, "無法檢查內容（7z、rar 只看得到檔名）", e.name)
        return
    budget = rules.CONTENT_BUDGET
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()   # 順序和 _list_zip 相同
        for i, e, ext in wanted:
            budget = _inspect(result, ext, e.name, lambda: z.open(infos[i]), budget)


def check(path, seven_zip=SEVEN_ZIP):
    path = Path(path).resolve()
    result = Result(path)
    check_name(result, path.name, inside=False)
    ext = _ext(path.name)
    try:
        kind = _kind(path)
        if ext in rules.WEB:
            _inspect(result, ext, path.name, lambda: open(path, "rb"), rules.CONTENT_BUDGET)
        if kind is None:
            if ext in rules.OOXML:
                result.add(CAUTION, "無法檢查內容（可能有密碼、損壞，或格式和副檔名不符）", path.name)
            if _ext(path.name) in rules.ARCHIVE:
                result.add(CAUTION, "無法檢查此格式或檔案已損壞，不知道裡面有什麼")
            return result
        entries = _list_zip(path) if kind == "zip" else _list_7z(path, seven_zip)
        archive_size = path.stat().st_size
    except Encrypted:
        result.add(CAUTION, "有密碼保護，連裡面的檔名都看不到。防毒通常也掃不到")
        return result
    except CannotList as e:
        result.add(CAUTION, f"無法檢查此格式：{e}")
        return result
    except Exception as e:  # 讀不出來就不能說它沒問題
        result.add(CAUTION, f"無法檢查（{type(e).__name__}），不知道裡面有什麼")
        return result

    result.listed = True
    result.names = [e.name for e in entries]
    if kind == "zip" and ext in rules.OOXML:
        # 使用者給的就是 Office 檔本身
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
            if any(n.lower().rsplit("/", 1)[-1] == "vbaproject.bin" for n in names):
                _macro_finding(result, ext, path.name)
        except Exception:
            result.add(CAUTION, "無法檢查內容（可能損壞）", path.name)
    try:
        _inspect_entries(result, path, kind, entries)
    except Exception as e:
        result.add(CAUTION, f"無法檢查內容（{type(e).__name__}）")
    if any(e.encrypted for e in entries):
        result.add(CAUTION, "有密碼保護，裡面的內容看不到，防毒通常也掃不到")
    if len(entries) > rules.MAX_ENTRIES:
        result.add(CAUTION, f"裡面檔案太多，只檢查了前 {rules.MAX_ENTRIES} 個")
    for e in entries[:rules.MAX_ENTRIES]:
        check_name(result, e.name, e.is_dir)
    total = sum(e.size for e in entries)
    if total >= rules.BOMB_FLOOR and total > archive_size * rules.BOMB_RATIO:
        result.add(DANGER, f"解壓後會膨脹超過 {rules.BOMB_RATIO} 倍，可能塞爆硬碟")
    elif total > rules.BIG_TOTAL:
        result.add(CAUTION, f"解壓後超過 {rules.BIG_TOTAL // 1024 ** 3} GB")
    return result


def program_advice_applies(result):
    """最後的建議要不要改用「壓縮檔裡有程式」那一段。只換文字，不影響判斷等級。

    本工具分不出程式是不是正常軟體，所以不猜。全部符合才換：
    - 外層是 .zip／.7z／.rar，而且讀得到清單。
    - 有「危險」原因，而且每一條都只是 rules.PROGRAM 這些副檔名「本身可以執行」。
    - 「注意」原因只能是「裡面又包了壓縮檔」。
    """
    if not result.listed or _ext(result.path.name) not in rules.PROGRAM_WRAPPERS:
        return False
    dangers = [f for f in result.findings if f.level == DANGER]
    return bool(dangers) and all(f.executable in rules.PROGRAM for f in dangers) and \
        all(f.reason == NESTED_REASON for f in result.findings if f.level == CAUTION)


def report(result, per_reason=3):
    """給一般使用者看的文字。"""
    title = {OK: "清單上沒有發現可疑的地方", CAUTION: "注意：先不要打開",
             DANGER: "危險：不要解壓、不要打開"}[result.level]
    lines = [title, "", f"檔案：{visible(result.path.name)}"]
    if result.listed:
        lines.append(f"裡面有 {len(result.names)} 個項目")
    grouped = {}
    for f in result.findings:
        grouped.setdefault((-f.level, f.reason), []).append(f.name)
    for (level, reason), names in sorted(grouped.items(), key=lambda kv: kv[0][0]):
        lines += ["", f"【{LEVEL_NAME[-level]}】{reason}"]
        shown = [n for n in names if n]
        for n in shown[:per_reason]:
            text = visible(n)
            lines.append("　" + (text if len(text) <= 80 else text[:35] + "…" + text[-40:]))
        if len(shown) > per_reason:
            lines.append(f"　…另外還有 {len(shown) - per_reason} 個")
    lines.append("")
    if result.level == OK:
        if not result.listed:
            lines.append("這不是壓縮檔，只檢查了檔名，沒有看內容。")
        lines.append("這不代表安全。本工具不是防毒，不確定來源就不要打開。")
    elif program_advice_applies(result):
        lines.append(PROGRAM_ADVICE)
    else:
        lines.append("不確定是誰傳的，就直接刪掉，並向傳的人用電話確認。")
    return "\n".join(lines)


def summary(results, title=None):
    """多個檔案合成一份文字。results 要先依嚴重度排好。"""
    lines = [title or f"檢疫區原有 {len(results)} 個檔案的檢查結果"]
    for r in results:
        lines += ["", "=" * 30, report(r)]
    return "\n".join(lines)
