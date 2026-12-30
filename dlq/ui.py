"""顯示層。檢查結果用有「用沙盒開啟」按鈕的視窗，其他訊息用 Windows 原生對話框。
測試時換掉 message_box／result_window，或用 --no-dialog。"""
import ctypes

from . import checker

ICONS = {0: 0x40, 1: 0x30, 2: 0x10}   # 資訊、警告、錯誤
TOPMOST = 0x40000 | 0x10000           # 最上層、拉到前景


def message_box(text, level):
    ctypes.windll.user32.MessageBoxW(None, text, "下載檢疫", ICONS[level] | TOPMOST)


def build_window(root, text, level, targets, open_sandbox):
    """在 root 上放結果文字和按鈕。回傳（沙盒按鈕, 選檔下拉選單或 None）。"""
    import tkinter as tk
    from tkinter import scrolledtext, ttk

    root.title("下載檢疫")
    bar = tk.Frame(root)
    bar.pack(side="bottom", fill="x", padx=10, pady=8)
    body = scrolledtext.ScrolledText(root, width=72, height=20, wrap="char",
                                     font=("Microsoft JhengHei UI", 11))
    body.insert("1.0", text)
    body.configure(state="disabled",
                   background={0: "#ffffff", 1: "#fff6d5", 2: "#ffe3e3"}[level])
    body.pack(fill="both", expand=True)

    chooser = None
    if len(targets) > 1:
        chooser = ttk.Combobox(bar, state="readonly", width=38,
                               values=[checker.visible(p.name) for p in targets])
        chooser.current(0)
        chooser.pack(side="left")

    def open_chosen():
        target = targets[chooser.current() if chooser else 0]
        try:
            open_sandbox(target)
        except (OSError, ValueError) as e:
            message_box(str(e), 1)

    button = tk.Button(bar, text="用沙盒開啟", command=open_chosen)
    button.pack(side="left", padx=8)
    tk.Button(bar, text="關閉", width=10, command=root.quit).pack(side="right")
    root.protocol("WM_DELETE_WINDOW", root.quit)
    root.bind("<Escape>", lambda _: root.quit())
    return button, chooser


def result_window(text, level, targets, open_sandbox):
    import tkinter as tk

    root = tk.Tk()
    try:
        build_window(root, text, level, targets, open_sandbox)
        root.attributes("-topmost", True)
        root.focus_force()
        root.mainloop()
    finally:
        root.destroy()


def show(text, level, dialog=True, targets=(), open_sandbox=None):
    print(text)   # pythonw 沒有主控台時 print 會自動忽略
    if not dialog:
        return
    if targets:
        try:
            result_window(text, level, list(targets), open_sandbox)
            return
        except Exception as e:  # 沒有 tkinter 之類：至少要讓使用者看到結果
            print(f"開不了結果視窗（{type(e).__name__}），改用簡易對話框")
    message_box(text, level)
