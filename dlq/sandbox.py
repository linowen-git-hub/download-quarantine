"""產生 Windows 沙盒設定檔（.wsb）：只給沙盒看一個檔案的副本，關網路、唯讀、關剪貼簿。"""
import os
import shutil
import subprocess
import tempfile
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


def open_in_sandbox(target):
    if not SANDBOX_EXE.exists():   # 先檢查，開不了就不要留下檔案副本
        raise FileNotFoundError(
            "這台電腦沒有開啟 Windows 沙盒。到「開啟或關閉 Windows 功能」勾選「Windows 沙盒」"
            "後重新開機（家用版沒有這個功能）。")
    wsb = write_wsb(target)
    subprocess.Popen([str(SANDBOX_EXE), str(wsb)])
    return wsb
