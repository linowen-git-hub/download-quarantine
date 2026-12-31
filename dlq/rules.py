"""判斷規則集中在這裡，要增減副檔名或門檻只改這個檔。"""

# 點兩下就可能執行程式、改系統設定或掛載磁碟的類型
EXECUTABLE = frozenset("""
exe scr com pif bat cmd ps1 psm1 vbs vbe js jse ws wsf wsh wsc sct hta lnk url scf
msi msp msix msixbundle appx appxbundle appinstaller application gadget jar reg inf
cpl dll ocx sys xll iso img vhd vhdx chm msc diagcab settingcontent-ms library-ms
search-ms wsb
py pyw pyz pyzw rdp xbap appref-ms website theme themepack msu mst ppkg vsto jnlp shb shs
ade adp mde accde
""".split())

# 壓縮檔裡可疑的只有這些程式時，最後的建議換一段說法（判斷等級不變）
PROGRAM = frozenset("exe msi msix msixbundle appx appxbundle dll".split())
PROGRAM_WRAPPERS = frozenset("zip 7z rar".split())   # 外層要是這些壓縮檔

# 這些副檔名給特別的說明文字
EXECUTABLE_REASON = {
    "lnk": "捷徑檔（.lnk），圖示可以偽裝成資料夾或文件，點兩下就執行它指向的程式",
    "url": "網址捷徑（.url），圖示可以偽裝，點兩下就打開或執行它指向的東西",
    **{e: f"磁碟映像（.{e}），點兩下會掛載；裡面的檔案可能不帶「網路下載」警告，就直接執行"
       for e in ("iso", "img", "vhd", "vhdx")},
}

# 不是程式，但打開後可能讓程式跑起來
RISKY = {
    **{e: f"OneNote 檔（.{e}）裡面可以藏附件程式，點圖示就執行" for e in ("one", "onepkg")},
    **{e: f"舊版 Office 格式（.{e}）可能帶有巨集程式" for e in
       ("doc", "dot", "xls", "xlt", "ppt", "pot", "pps")},
    **{e: f"網頁封存檔（.{e}）裡面可能藏有程式碼" for e in ("mht", "mhtml")},
    **{e: f"Excel 查詢檔（.{e}）打開時可能向外抓資料或執行指令" for e in ("iqy", "slk")},
}

MACRO = frozenset("docm dotm xlsm xltm xlam xlsb pptm potm ppam ppsm".split())

# 新版 Office 檔本身是 zip，打開看裡面有沒有巨集
OOXML = frozenset("docx dotx xlsx xltx pptx potx ppsx".split()) | MACRO
# 網頁類：看內容有沒有程式碼
WEB = frozenset("htm html xhtml xht shtml svg".split())

ARCHIVE = frozenset("zip 7z rar tar gz tgz bz2 tbz xz txz zst cab arj lzh lha ace z".split())

# 雙副檔名時，倒數第二個看起來像這些就是在假裝
DECOY = frozenset("""
pdf doc docx xls xlsx ppt pptx odt ods txt rtf csv htm html jpg jpeg png gif bmp
mp3 mp4 mov avi zip rar 7z
""".split())

# 改變文字顯示方向的控制字元（RLO 等）
BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# 看起來像空白或完全看不見的字元（一般空白另外用 isspace 判斷）
INVISIBLE = frozenset("\u115f\u1160\u180e\u200b\u200c\u200d\u2060\u2800\u3164\ufeff\uffa0"
                      "\u00ad\u034f\u2061\u2062\u2063\u2064") | frozenset(
    map(chr, range(0xE0000, 0xE0080)))
# 變體選擇符：表情符號常用，只有緊貼副檔名的點（或在副檔名裡）才算看不見字元
SELECTORS = frozenset(map(chr, range(0xFE00, 0xFE10)))
# 後面接變體選擇符屬正常寫法、但 Unicode 分類不是「符號」的表情字元
EMOJI_NOT_SYMBOL = frozenset("\u203c\u2049\u2139\u3030\u303d")

PADDING_RUN = 5                      # 連續幾個空白算「藏副檔名」
BIG_TOTAL = 1024 ** 3                # 解開後超過 1 GB
BOMB_RATIO = 100                     # 解開後是壓縮檔的幾倍
BOMB_FLOOR = 10 * 1024 * 1024        # 解開後小於 10 MB 就不看倍數，避免小文字檔誤報
MAX_ENTRIES = 50_000
CONTENT_MAX = 50 * 1024 * 1024       # 單一檔案最多讀這麼多來看內容
CONTENT_BUDGET = 200 * 1024 * 1024   # 一次檢查總共最多讀這麼多
