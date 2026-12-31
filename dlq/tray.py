"""Windows 右下角通知區圖示。只用標準庫 ctypes；做不到時 show() 回傳 False，不丟例外。

圖示掛在一個看不見的訊息視窗上。Tk 的事件迴圈本來就會處理同一個執行緒的所有視窗訊息，
所以不必另外抽訊息。視窗程序只把事件記下來、完全不碰 Tk
（在 Tk 的迴圈裡從 ctypes 回呼再呼叫 Tk，會讓 Python 整個當掉），由監看迴圈用 take() 取走。"""
import ctypes
import functools
import sys
import time
from ctypes import wintypes

CLASS = "DownloadQuarantineTray"
CALLBACK = 0x8000 + 1                       # WM_APP + 1
ADD, MODIFY, DELETE = 0, 1, 2
MOUSE = {0x202: "open", 0x203: "open", 0x205: "menu"}   # 左鍵放開、左鍵雙擊、右鍵放開
STALE = 3                                   # 秒：過太久的右鍵不再跳選單

_icons = {}                                 # 視窗代碼 -> TrayIcon


class GUID(ctypes.Structure):
    _fields_ = [("Data", ctypes.c_ubyte * 16)]


class NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON), ("szTip", wintypes.WCHAR * 128),
                ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
                ("szInfo", wintypes.WCHAR * 256), ("uVersion", wintypes.UINT),
                ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
                ("guidItem", GUID), ("hBalloonIcon", wintypes.HICON)]


class IDENTIFIER(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
                ("guidItem", GUID)]


def _menu_owner():
    """Tk 跳右鍵選單時用的那個隱藏視窗（同一個執行緒）。找不到回傳 None。"""
    user32, found = _api()[0], []

    def look(hwnd, _):
        name = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(hwnd, name, 64)
        if name.value == "MenuWindowClass":
            found.append(hwnd)
        return not found

    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)(look)
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD
    user32.EnumThreadWindows(kernel32.GetCurrentThreadId(), callback, 0)
    return found[0] if found else None


def clip(text, limit=127):
    """提示文字最多 127 個 UTF-16 單位，超過就截短。"""
    data = text.encode("utf-16-le", "replace")
    if len(data) <= limit * 2:
        return text
    return data[:(limit - 1) * 2].decode("utf-16-le", "ignore") + "…"


@functools.lru_cache(maxsize=None)
def _api():
    """載入 DLL、設好型別、註冊視窗類別。整個程式只做一次。"""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    lresult = ctypes.c_ssize_t
    wndproc = ctypes.WINFUNCTYPE(lresult, wintypes.HWND, wintypes.UINT,
                                 wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASS(ctypes.Structure):
        _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", wndproc),
                    ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                    ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

    def declare(function, result, *arguments):
        function.restype, function.argtypes = result, arguments

    declare(user32.DefWindowProcW, lresult, wintypes.HWND, wintypes.UINT,
            wintypes.WPARAM, wintypes.LPARAM)
    declare(user32.RegisterClassW, wintypes.ATOM, ctypes.POINTER(WNDCLASS))
    declare(user32.CreateWindowExW, wintypes.HWND, wintypes.DWORD, wintypes.LPCWSTR,
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID)
    declare(user32.DestroyWindow, wintypes.BOOL, wintypes.HWND)
    declare(user32.SetForegroundWindow, wintypes.BOOL, wintypes.HWND)
    declare(user32.RegisterWindowMessageW, wintypes.UINT, wintypes.LPCWSTR)
    declare(user32.GetSystemMetrics, ctypes.c_int, ctypes.c_int)
    declare(user32.LoadImageW, wintypes.HANDLE, wintypes.HINSTANCE, wintypes.LPCWSTR,
            wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT)
    declare(user32.LoadIconW, wintypes.HICON, wintypes.HINSTANCE, ctypes.c_void_p)
    declare(user32.DestroyIcon, wintypes.BOOL, wintypes.HICON)
    declare(shell32.Shell_NotifyIconW, wintypes.BOOL, wintypes.DWORD,
            ctypes.POINTER(NOTIFYICONDATA))
    declare(shell32.Shell_NotifyIconGetRect, ctypes.c_long, ctypes.POINTER(IDENTIFIER),
            ctypes.POINTER(wintypes.RECT))
    declare(user32.ChangeWindowMessageFilterEx, wintypes.BOOL, wintypes.HWND, wintypes.UINT,
            wintypes.DWORD, ctypes.c_void_p)
    declare(user32.GetClassNameW, ctypes.c_int, wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    declare(user32.EnumThreadWindows, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
            wintypes.LPARAM)
    declare(kernel32.GetModuleHandleW, wintypes.HMODULE, wintypes.LPCWSTR)
    taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")

    def handle(hwnd, message, wparam, lparam):
        icon = _icons.get(hwnd)
        if icon:
            if message == CALLBACK:
                event = MOUSE.get(lparam & 0xFFFF)
                if event:
                    icon.events.append((event, time.monotonic()))
                return 0
            if message == taskbar_created and icon.wanted:  # 檔案總管重開過，圖示要重加
                # 主螢幕縮放改變也會廣播這個訊息，那時圖示還在：先刪再加
                icon._notify(DELETE)
                icon.shown = False
                if not icon.show():
                    icon.events.append(("lost", time.monotonic()))
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)

    window_class = WNDCLASS()
    window_class.lpfnWndProc = procedure = wndproc(handle)
    window_class.hInstance = kernel32.GetModuleHandleW(None)
    window_class.lpszClassName = CLASS
    if not user32.RegisterClassW(ctypes.byref(window_class)):
        raise ctypes.WinError(ctypes.get_last_error())
    # procedure 一定要跟著快取一起留著，被回收的話 Windows 會呼叫到不存在的函式
    return user32, shell32, window_class.hInstance, procedure, taskbar_created


class TrayIcon:
    def __init__(self, tip, icon_path):
        self.shown, self.events, self.hwnd, self._loaded = False, [], None, None
        self.wanted = False     # 監看視窗想要有圖示（不管有沒有放成功）
        if sys.platform != "win32":
            return
        hwnd = None
        try:
            user32, _, instance, _, taskbar_created = _api()
            # 頂層視窗（不是 message-only），才收得到 TaskbarCreated 廣播
            hwnd = user32.CreateWindowExW(0, CLASS, CLASS, 0, 0, 0, 0, 0,
                                          None, None, instance, None)
            if not hwnd:
                return
            size = user32.GetSystemMetrics(49), user32.GetSystemMetrics(50)   # 小圖示
            self._loaded = user32.LoadImageW(None, str(icon_path), 1, *size, 0x10)
            data = NOTIFYICONDATA(cbSize=ctypes.sizeof(NOTIFYICONDATA), hWnd=hwnd, uID=1,
                                  uFlags=0x1 | 0x2 | 0x4,     # 訊息、圖示、提示
                                  uCallbackMessage=CALLBACK, szTip=clip(tip))
            data.hIcon = self._loaded or user32.LoadIconW(None, 32512)        # 預設圖示
            self.data, self.hwnd = data, hwnd
            _icons[hwnd] = self
        except Exception as e:      # 通知區只是方便，不能讓監看掛掉
            print(f"通知區圖示做不起來（{type(e).__name__}）")
            if hwnd:
                user32.DestroyWindow(hwnd)
                if self._loaded:
                    user32.DestroyIcon(self._loaded)
            return
        try:        # 用系統管理員身分執行時，也要收得到檔案總管重開的廣播
            user32.ChangeWindowMessageFilterEx(hwnd, taskbar_created, 1, None)
        except Exception:
            pass

    def _notify(self, action):
        try:
            return bool(_api()[1].Shell_NotifyIconW(action, ctypes.byref(self.data)))
        except Exception:
            return False

    def set_tip(self, tip):
        if self.hwnd:
            self.data.szTip = clip(tip)
            if self.shown:
                self._notify(MODIFY)

    def show(self):
        self.wanted = True
        if self.hwnd and not self.shown:
            # 檔案總管忙的時候會回失敗、圖示其實放上去了，所以再查一次
            self.shown = self._notify(ADD) or self.exists()
        return self.shown

    def hide(self):
        self.wanted = self.shown = False
        if self.hwnd:
            self._notify(DELETE)      # 沒記到放上去也刪一次，免得留下殘影

    def exists(self):
        """問 Windows 這個圖示現在在不在（收在「^」裡也算在）。"""
        if not self.hwnd:
            return False
        try:
            identifier = IDENTIFIER(cbSize=ctypes.sizeof(IDENTIFIER), hWnd=self.hwnd, uID=1)
            return _api()[1].Shell_NotifyIconGetRect(
                ctypes.byref(identifier), ctypes.byref(wintypes.RECT())) == 0
        except Exception:
            return False

    def take(self):
        """取走還沒處理的事件："open"、"menu"、"lost"。"""
        now, events = time.monotonic(), []
        while self.events:
            event, when = self.events.pop(0)
            if event != "menu" or now - when < STALE:
                events.append(event)
        return events

    def foreground(self):
        """跳右鍵選單前要先把選單的擁有者拉到前景，點別的地方選單才會收起來。"""
        if self.hwnd:
            try:
                owner = _menu_owner()
            except Exception:
                owner = None
            _api()[0].SetForegroundWindow(owner or self.hwnd)

    def close(self):
        self.hide()
        if self.hwnd:
            _icons.pop(self.hwnd, None)
            user32 = _api()[0]
            user32.DestroyWindow(self.hwnd)
            if self._loaded:
                user32.DestroyIcon(self._loaded)
            self.hwnd = None
