"""顯示層。檢查結果用有「用沙盒開啟」按鈕的視窗，其他訊息用 Windows 原生對話框。
另有雙擊開啟時的小視窗和監看中的視窗。
測試時換掉 message_box／result_window／home_window／ask_file，或用 --no-dialog。"""
import ctypes
import os
import time
from pathlib import Path

from . import autostart, checker
from .tray import TrayIcon

ICONS = {0: 0x40, 1: 0x30, 2: 0x10}   # 資訊、警告、錯誤
TOPMOST = 0x40000 | 0x10000           # 最上層、拉到前景
ICON = Path(__file__).resolve().parent.parent / "assets" / "icon" / "icon-a.ico"
FONT = "Microsoft JhengHei UI"
HELP = """下載檢疫是做什麼的
收到陌生的壓縮檔，先不要解壓，用它看看裡面裝了什麼。
它不解壓、不執行、不連網，也不上傳任何資料。

請先知道這些限制
・這不是防毒軟體。沒發現問題，不代表安全。
・有密碼的壓縮檔，看不到裡面的內容。
・壓縮檔裡面又包壓縮檔時，只檢查最外層。
・PDF、圖片等檔案裡藏的惡意內容掃不出來。
・7z、rar 要電腦有安裝 7-Zip 才看得到清單。

不確定是誰傳的，就不要打開，打電話向對方確認。

專案網址
https://github.com/linowen-git-hub/download-quarantine"""


def set_icon(window, path=ICON):
    """換視窗圖示。圖檔不見或壞掉就用預設的，不影響功能。"""
    if not Path(path).is_file():
        return
    try:
        window.iconbitmap(str(path))
    except Exception:
        pass


def _button(parent, text, command, **options):
    """鍵盤也好按的按鈕：Tab 移動、Enter 或空白鍵按下。"""
    import tkinter as tk

    button = tk.Button(parent, text=text, command=command, pady=8,
                       font=(FONT, 13), highlightthickness=3,
                       highlightcolor="#1a5fd0", **options)
    button.bind("<Return>", lambda _: button.invoke())
    return button


DISABLED = "已在工作管理員停用，請到工作管理員「啟動應用程式」重新啟用。"
STALE = "自動監看設定已失效（程式可能搬過位置），下次登入不會啟動。"
MOVED = "自動監看目前指向舊位置的程式（{}），按「更新設定」改成這一份。"
OTHER = "自動監看登記的資料夾和現在選的不一樣，按「更新設定」改成現在這個。"


def folder_name(folder, label=None):
    """按鈕上顯示的資料夾名稱（太長就截掉）。label：呼叫端給的稱呼。"""
    if folder is None:
        return "檢疫區"
    name = checker.visible(label or folder.name or str(folder))
    return name if len(name) <= 16 else name[:15] + "…"


def build_autostart(parent, folder=None, label=None):
    """「登入時自動監看」勾選框和它的狀態說明。非 Windows 不顯示，回傳 None。"""
    if not autostart.supported():
        return None
    import tkinter as tk

    variable = tk.IntVar(parent, value=0)

    def refresh():
        old, other = None, False
        try:
            current = autostart.state()
            if current == "stale":
                other = autostart.other_folder()
                old = None if other else autostart.old_target()
        except Exception:                        # 登錄檔內容怪異也不能讓視窗開不起來
            current = "off"
        variable.set(int(current == "on"))       # 只有下次登入真的會啟動才打勾
        note.pack_forget()
        update.pack_forget()
        cancel.pack_forget()
        if current in ("disabled", "stale"):
            stale = OTHER if other else MOVED.format(checker.visible(old)) if old else STALE
            note.configure(text=DISABLED if current == "disabled" else stale)
            note.pack(after=box)
            cancel.pack(after=note, pady=4)      # 這兩種狀態勾選框沒打勾，要另外給關掉的方法
        if current == "stale":
            update.pack(after=note, pady=4)

    def apply(on):
        try:
            autostart.set_enabled(on)
        except Exception as e:
            message_box(f"設定沒有成功：{checker.visible(str(e))}", 1)
        refresh()

    box = tk.Checkbutton(parent, text=f"登入 Windows 時自動開始監看「{folder_name(folder, label)}」",
                         variable=variable, command=lambda: apply(bool(variable.get())),
                         font=(FONT, 12), pady=8, highlightthickness=3,
                         highlightcolor="#1a5fd0")
    box.state_variable = variable        # 留住變數，不然會被回收
    box.bind("<Return>", lambda _: box.invoke())
    box.pack(pady=(8, 0))
    note = tk.Label(parent, font=(FONT, 11), fg="#8a4b00", wraplength="285p", justify="left")
    update = _button(parent, "更新設定", lambda: apply(True))
    cancel = _button(parent, "取消自動監看", lambda: apply(False))
    refresh()
    if autostart.legacy_task():
        tk.Label(parent, font=(FONT, 11), fg="#8a4b00", wraplength="285p", justify="left",
                 text="已有舊的排程，請用 tools\\register_autostart.ps1 -Remove 移除，避免開兩個。"
                 ).pack()
    return box


def build_home(root, choose, folder=None, label=None):
    """三個主要按鈕加一排選資料夾的按鈕。按了呼叫 choose("check"／"watch"／"pick"／
    "downloads"／"quarantine")。回傳三個主要按鈕。"""
    import tkinter as tk

    root.title("下載檢疫")
    root.resizable(False, False)
    set_icon(root)
    frame = tk.Frame(root, padx=24, pady=18)
    frame.pack(fill="both", expand=True)
    tk.Label(frame, text="收到陌生的壓縮檔，先不要打開。", font=(FONT, 14, "bold")).pack()
    tk.Label(frame, text="先在這裡看看裡面裝了什麼。", font=(FONT, 12)).pack(pady=(2, 12))
    buttons = [_button(frame, "選一個檔案檢查", lambda: choose("check")),
               _button(frame, f"開始監看「{folder_name(folder, label)}」", lambda: choose("watch")),
               _button(frame, "說明", lambda: show_help(root))]
    for button in buttons[:2]:
        button.pack(fill="x", pady=5)
    row = tk.Frame(frame)                     # 換監看的資料夾
    row.pack(fill="x")
    for text, value in (("選其他資料夾", "pick"), ("監看「下載」", "downloads"),
                        ("改回「檢疫區」", "quarantine")):
        small = _button(row, text, lambda value=value: choose(value))
        small.configure(font=(FONT, 11), pady=3)
        small.pack(side="left", expand=True, fill="x", padx=2)
    buttons[2].pack(fill="x", pady=5)
    build_autostart(frame, folder, label)
    root.bind("<Escape>", lambda _: root.quit())
    root.protocol("WM_DELETE_WINDOW", root.quit)
    return buttons


def show_help(parent):
    import tkinter as tk

    top = tk.Toplevel(parent)
    top.title("說明")
    set_icon(top)
    body = tk.Text(top, width=58, height=18, wrap="char", padx=16, pady=12,
                   font=(FONT, 12), relief="flat")
    body.insert("1.0", HELP)
    body.configure(state="disabled")

    def close(_=None):
        top.destroy()
        parent.focus_force()
        return "break"      # Esc 只關說明，不要連主視窗一起關

    button = _button(top, "關閉", close, width=10)
    button.pack(side="bottom", pady=10)
    body.pack(fill="both", expand=True)
    top.bind("<Escape>", close)
    top.transient(parent)
    top.grab_set()
    button.focus_set()
    return top


def home_window(folder=None, label=None):
    """開小視窗等使用者選。回傳 build_home 的選項，關掉視窗則回傳 None。"""
    import tkinter as tk

    root = tk.Tk()
    chosen = []

    def choose(value):
        chosen.append(value)
        root.quit()

    try:
        build_home(root, choose, folder, label)[0].focus_force()
        root.mainloop()
    finally:
        root.destroy()
    return chosen[0] if chosen else None


def ask_file():
    """開檔案對話框。取消回傳空字串。"""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    set_icon(root)
    try:
        return filedialog.askopenfilename(parent=root, title="選一個要檢查的檔案") or ""
    finally:
        root.destroy()


def ask_folder(initial):
    """開選資料夾對話框。取消回傳空字串。"""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    set_icon(root)
    try:
        return filedialog.askdirectory(parent=root, title="選要監看的資料夾",
                                       initialdir=str(initial), mustexist=True) or ""
    finally:
        root.destroy()


class WatchWindow:
    """監看中的視窗。監看迴圈用 sleep 代替 time.sleep，等待時視窗才能回應。
    按最小化會收到右下角通知區；通知區做不到時照舊停在工作列。"""

    def __init__(self, folder, root=None, minimized=False, note=""):
        import tkinter as tk

        self.stopped = False
        self._retry = 0               # 通知區放不上去時，過一會再試
        self._verify = 0              # 視窗藏著的時候，下次確認圖示還在的時間
        self.root = root = root or tk.Tk()
        root.title("下載檢疫：監看中")
        root.resizable(False, False)
        set_icon(root)
        frame = tk.Frame(root, padx=24, pady=18)
        frame.pack()
        self.folder = checker.visible(str(folder))
        self.heading = tk.Label(frame, text="監看中", font=(FONT, 16, "bold"))
        self.heading.pack()
        tk.Label(frame, font=(FONT, 12), justify="left", wraplength="315p",   # 點數：跟著螢幕縮放
                 text="把收到的檔案放進下面這個資料夾，就會自動檢查：\n\n"
                      f"{self.folder}\n\n"
                      "只檢查監看資料夾裡新出現的檔案和新資料夾（例如新下載的壓縮檔、解壓出來的資料夾）；"
                      "放進原本就有的子資料夾裡的不檢查。\n\n" + (f"{note}\n\n" if note else "") +
                      "按「最小化」會收到右下角通知區，繼續監看；"
                      "點一下那裡的圖示就能叫回來（找不到就按「^」）。\n"
                      "要停止：按下面的「停止監看」，或關掉這個視窗。").pack(pady=12)
        self.button = button = _button(frame, "停止監看", self.stop)
        button.pack(fill="x")
        self.menu = tk.Menu(root, tearoff=0)      # 通知區圖示的右鍵選單
        self.menu.add_command(label="開啟視窗", command=self.restore)
        self.menu.add_command(label="停止監看", command=self.stop)
        self.tray = TrayIcon(f"下載檢疫：監看中\n{self.folder}", ICON)
        root.protocol("WM_DELETE_WINDOW", self.stop)
        root.bind("<Escape>", lambda _: self.stop())
        if minimized:                 # 開機自動啟動：不打擾，直接進通知區
            self._to_tray()
        else:
            button.focus_force()
        root.update()

    def status(self, lost):
        """資料夾讀不到時，視窗和通知區都要看得出來現在沒有在監看。"""
        text = "沒有在監看" if lost else "監看中"
        self.heading.configure(text=text + ("（資料夾讀不到）" if lost else ""))
        self.root.title(f"下載檢疫：{text}")
        self.tray.set_tip(f"下載檢疫：{text}\n{self.folder}")

    def _to_tray(self):
        if self.tray.show():          # 圖示放上去了才藏視窗，不然會叫不回來
            self.root.withdraw()
            self._verify = time.monotonic() + 5
        else:
            self._to_taskbar()

    def _to_taskbar(self):
        self.root.iconify()
        self._retry = time.monotonic() + 5        # 剛登入時工作列可能還沒好

    def restore(self):
        self._retry = 0
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)     # 拿不到前景權時也要蓋在最上面
        self.root.attributes("-topmost", False)
        self.button.focus_force()
        self.tray.hide()

    def pump(self):
        """處理通知區的點擊，並把剛被最小化的視窗收進通知區。"""
        for event in self.tray.take():
            if self.stopped:
                return
            if event == "open":
                self.restore()
            elif event == "menu":
                self.tray.foreground()
                try:
                    self.menu.tk_popup(*self.root.winfo_pointerxy())
                finally:
                    self.menu.grab_release()
            elif self.root.state() == "withdrawn":    # 圖示不見又加不回去：回到工作列
                self._to_taskbar()
        if self.stopped:
            return
        state, now = self.root.state(), time.monotonic()
        if state == "iconic" and now >= self._retry:
            self._to_tray()
        elif state == "withdrawn" and now >= self._verify:
            self._verify = now + 5    # 視窗藏著、圖示又不見的話，就看不見也停不掉了
            if not self.tray.exists():
                self.tray.hide()
                self._to_taskbar()

    def stop(self):
        self.stopped = True
        self.tray.hide()
        self.root.withdraw()

    def sleep(self, seconds):
        end = time.monotonic() + seconds
        while True:
            self.root.update()
            self.pump()
            if self.stopped:
                raise KeyboardInterrupt      # watch.watch 原本的停止方式
            if time.monotonic() >= end:
                return
            time.sleep(0.05)

    def close(self):
        self.tray.close()
        self.root.destroy()


def dpi_aware():
    """告訴 Windows 自己處理縮放，螢幕放大時文字才不會糊。做不到就算了。"""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (OSError, AttributeError):
        pass


def message_box(text, level):
    ctypes.windll.user32.MessageBoxW(None, text, "下載檢疫", ICONS[level] | TOPMOST)


def build_window(root, text, level, targets, open_sandbox, base=None):
    """在 root 上放結果文字和按鈕。回傳（沙盒按鈕, 選檔下拉選單或 None）。"""
    import tkinter as tk
    from tkinter import scrolledtext, ttk

    root.title("下載檢疫")
    set_icon(root)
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
        chooser = ttk.Combobox(bar, state="readonly", width=30, font=(FONT, 12),
                               values=[checker.visible(os.path.relpath(p.resolve(), base)
                                                       if base else p.name) for p in targets])
        chooser.current(0)
        chooser.pack(side="left")

    def open_chosen():
        target = targets[chooser.current() if chooser else 0]
        try:
            open_sandbox(target)
        except (OSError, ValueError) as e:
            message_box(checker.visible(str(e)), 1)

    button = _button(bar, "用沙盒開啟", open_chosen, padx=16)
    button.pack(side="left", padx=8)
    _button(bar, "關閉", root.quit, width=10).pack(side="right")
    root.protocol("WM_DELETE_WINDOW", root.quit)
    root.bind("<Escape>", lambda _: root.quit())
    return button, chooser


def result_window(text, level, targets, open_sandbox, base=None):
    import tkinter as tk

    root = tk.Tk()
    try:
        build_window(root, text, level, targets, open_sandbox, base)
        root.attributes("-topmost", True)
        root.focus_force()
        root.mainloop()
    finally:
        root.destroy()


def show(text, level, dialog=True, targets=(), open_sandbox=None, base=None):
    print(text)   # pythonw 沒有主控台時 print 會自動忽略
    if not dialog:
        return
    if targets:
        try:
            extra = {} if base is None else {"base": base}
            result_window(text, level, list(targets), open_sandbox, **extra)
            return
        except Exception as e:  # 沒有 tkinter 之類：至少要讓使用者看到結果
            print(f"開不了結果視窗（{type(e).__name__}），改用簡易對話框")
    message_box(text, level)
