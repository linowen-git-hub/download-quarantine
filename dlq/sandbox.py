"""產生 Windows 沙盒設定檔（.wsb）：只給沙盒看一個檔案的副本，關網路、唯讀、關剪貼簿。"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

SANDBOX_EXE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsSandbox.exe"
# 檔案在沙盒裡出現的位置
INSIDE = r"C:\Users\WDAGUtilityAccount\Desktop\檢疫區"


def write_wsb(target, out_dir=None):
    target = Path(target).resolve()
    out_dir = Path(out_dir or Path(tempfile.gettempdir()) / "dlq")
    out_dir.mkdir(parents=True, exist_ok=True)
    # 每次一個新資料夾，只放要看的那一個檔案，同資料夾的其他檔案不會進沙盒
    folder = Path(tempfile.mkdtemp(dir=out_dir)).resolve()
    shutil.copyfile(target, folder / target.name)
    root = ET.Element("Configuration")
    for tag in ("Networking", "ClipboardRedirection", "PrinterRedirection",
                "AudioInput", "VideoInput", "vGPU"):
        ET.SubElement(root, tag).text = "Disable"
    # 沙盒視窗（在主機上跑的那一端）放進受限容器，就算有東西從沙盒打到視窗程式，能碰的也很少
    ET.SubElement(root, "ProtectedClient").text = "Enable"
    # 記憶體上限，避免惡意程式把整台電腦拖慢
    ET.SubElement(root, "MemoryInMB").text = "4096"
    mapped = ET.SubElement(ET.SubElement(root, "MappedFolders"), "MappedFolder")
    ET.SubElement(mapped, "HostFolder").text = str(folder)
    ET.SubElement(mapped, "SandboxFolder").text = INSIDE
    ET.SubElement(mapped, "ReadOnly").text = "true"
    # 進沙盒後只打開資料夾，不執行也不解壓裡面的檔案
    command = ET.SubElement(ET.SubElement(root, "LogonCommand"), "Command")
    command.text = f'explorer.exe "{INSIDE}"'
    wsb = folder.with_suffix(".wsb")      # 放在對應資料夾外面
    ET.ElementTree(root).write(wsb, encoding="utf-8", xml_declaration=True)
    return wsb


# 本工具在 %TEMP%\dlq 建的東西：mkdtemp 的資料夾，和同名的設定檔
OURS = re.compile(r"tmp[a-z0-9_]{8}(\.wsb)?")


def _is_link(info):
    """符號連結或連接點（junction）：指到別的地方，不能跟進去刪。"""
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def clean_old_copies(keep, max_age=24 * 3600):
    r"""刪掉超過一天的舊副本。只碰 %TEMP%\dlq 底下、本工具命名格式的項目。
    keep 是這次要開的檔案，它所在的那一份不刪。"""
    out = Path(tempfile.gettempdir()) / "dlq"
    keep = Path(keep).resolve()
    try:
        if _is_link(out.lstat()):
            return
        entries = list(out.iterdir())
    except OSError:
        return
    for entry in entries:
        try:
            info = entry.lstat()
            if (not OURS.fullmatch(entry.name) or _is_link(info)
                    or time.time() - info.st_mtime < max_age or entry.resolve() in keep.parents):
                continue
            if stat.S_ISDIR(info.st_mode):
                shutil.rmtree(entry, ignore_errors=True)   # rmtree 不會跟進裡面的連接點
            else:
                entry.unlink()
        except OSError:
            pass                                           # 刪不掉就下次再說


def open_in_sandbox(target):
    if not SANDBOX_EXE.exists():   # 先檢查，開不了就不要留下檔案副本
        raise FileNotFoundError(
            "這台電腦沒有開啟 Windows 沙盒。到「開啟或關閉 Windows 功能」勾選「Windows 沙盒」"
            "後重新開機（家用版沒有這個功能）。")
    clean_old_copies(target)
    wsb = write_wsb(target)
    subprocess.Popen([str(SANDBOX_EXE), str(wsb)])
    return wsb
