# 第三方元件授權聲明 / Third-party notices

下載檢疫本身採 [MIT 授權](LICENSE)。打包好的 `dlq.exe`（download-quarantine-windows.zip）另外包含下列元件。
授權原文放在 zip 的 `licenses` 資料夾。

The packaged `dlq.exe` includes the components below. Full license texts are in the `licenses` folder of the zip.

| 元件 Component | 授權 License | 來源 Source |
|---|---|---|
| Python（直譯器與標準函式庫 interpreter and standard library） | PSF License | https://www.python.org/ ・ https://docs.python.org/3/license.html |
| Tcl/Tk（視窗介面 GUI toolkit） | Tcl/Tk license（BSD 類 BSD-style） | https://www.tcl-lang.org/ ・ https://www.tcl-lang.org/software/tcltk/license.html |
| PyInstaller bootloader | GPL 2.0 或之後版本，附 bootloader 例外 GPL-2.0-or-later with the bootloader exception | https://pyinstaller.org/ ・ https://github.com/pyinstaller/pyinstaller/blob/develop/COPYING.txt |
| PyInstaller runtime hooks | Apache License 2.0 | https://github.com/pyinstaller/pyinstaller ・ https://www.apache.org/licenses/LICENSE-2.0 |

Tcl 和 Tk 的授權原文分別是 `licenses/Tcl-license.terms` 與 `licenses/Tk-license.terms`。

The Tcl and Tk license texts are `licenses/Tcl-license.terms` and `licenses/Tk-license.terms`.

Python 的 Windows 版還附帶其他函式庫（例如 OpenSSL、libffi、bzip2、Microsoft C 執行階段），
它們的聲明列在 `licenses/Python-LICENSE.txt` 與上面的 Python 授權頁。

The Windows build of Python also ships other libraries (such as OpenSSL, libffi, bzip2 and the Microsoft C runtime);
their notices are in `licenses/Python-LICENSE.txt` and on the Python license page above.
