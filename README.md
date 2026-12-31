# 下載檢疫（download-quarantine）

[English](README.en.md)

收到陌生或可疑的壓縮檔時，**先不要解壓**，用這個工具看看裡面裝了什麼。
它讀壓縮檔的內容清單，網頁和 Office 檔另外在記憶體裡看有沒有程式碼或巨集。
不解壓到硬碟、不執行、不連網、不上傳任何資料。

## 能做什麼

- 列出壓縮檔裡可以執行的檔案（`.exe`、`.bat`、`.js`、`.iso` 等）。
- 捷徑偽裝：標出 `.lnk`、`.url`，它們的圖示可以偽裝成資料夾或文件。
- 假檔名：雙副檔名（`發票.pdf.exe`）、用大量空白把副檔名推到看不見、改變文字方向的字元。
- 巨集：`.docx`、`.xlsx`、`.pptx` 裡面藏了巨集會標為危險。
- 網頁程式碼：`html`、`svg` 裡有會執行的程式碼會提醒。
- 解壓時想把檔案放到別的資料夾或開機啟動位置、解壓後異常膨脹、有密碼保護。
- 監看一個資料夾，放進檔案就自動檢查；需要打開時可改用 Windows 沙盒。

介面和訊息是繁體中文。

## 限制（請先看）

- **這不是防毒軟體。** 清單上沒發現問題，不代表安全。例如正常名稱的 PDF 或 Office 檔裡仍可能有惡意內容。
- **有密碼的壓縮檔，裡面的內容看不到**；連檔名也加密時，什麼都看不到。
- 壓縮檔裡又包壓縮檔時，只檢查最外層。
- 只看網頁（html、svg 等）和新版 Office 檔的內容；PDF、圖片和其他檔案裡的惡意內容掃不出來。
- 網頁程式碼是用常見寫法比對，刻意改寫過的可能漏掉。
- 7z、rar 只看得到檔名，裡面的網頁和 Office 檔會顯示「無法檢查內容」。
- 判斷靠清單裡寫的檔名和大小。刻意做壞的壓縮檔，清單可能和實際解出來的不一樣。
- 7z、rar 需要電腦裝有 7-Zip（`C:\Program Files\7-Zip\7z.exe`），否則會顯示「無法檢查此格式」。

## 安裝

需要 Windows。兩種方式選一種。

### 一般人：下載打包好的程式（不用裝 Python）

1. 下載 [download-quarantine-windows.zip](https://github.com/owen0055494-code/download-quarantine/releases/latest/download/download-quarantine-windows.zip)。
2. 在 zip 上按右鍵 →「解壓縮全部」。整個資料夾要留在一起，不要只把 `dlq.exe` 搬出來。
3. 雙擊 `dlq.exe`。
4. 第一次會跳出藍色的「Windows 已保護您的電腦」（因為程式沒有付費的數位簽章）：按「其他資訊」→「仍要執行」。

**確認下載的檔案沒被換過（建議做）**：在存放 zip 的資料夾開 PowerShell，執行下面這行，
結果要和 [Releases 頁面](https://github.com/owen0055494-code/download-quarantine/releases/latest) 上寫的 SHA-256 完全一樣；不一樣就不要執行。

```powershell
Get-FileHash .\download-quarantine-windows.zip -Algorithm SHA256
```

exe 內含的第三方元件授權見 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

### 會用 Python 的人：下載原始碼

需要 Python 3.10 以上（結果視窗用 Python 內建的 tkinter），不用安裝任何套件。
在 [專案頁面](https://github.com/owen0055494-code/download-quarantine) 按「Code」→「Download ZIP」，解壓後在那個資料夾開 PowerShell。

## 怎麼用

最簡單的用法：不打任何參數執行 `python -m dlq`（或雙擊打包好的 `dlq.exe`），會開一個小視窗，按按鈕就能檢查檔案或監看檢疫區。把檔案路徑直接接在後面（或把檔案拖到打包好的程式上），就是檢查那個檔案；一次拖多個會合成一個結果視窗。

以下指令都在本資料夾執行。

```powershell
python -m dlq                                    # 開小視窗
python -m dlq "C:\路徑\收到的檔案.zip"          # 檢查一個檔案（同 check）
python -m dlq check "C:\路徑\收到的檔案.zip"    # 檢查一個檔案
python -m dlq watch                             # 監看桌面的「檢疫區」
python -m dlq watch --window                    # 同上，開「監看中」視窗（加 --minimized 直接收進通知區）
python -m dlq watch --folder "D:\檢疫區"        # 監看別的資料夾
python -m dlq sandbox "C:\路徑\收到的檔案.zip"  # 用 Windows 沙盒開啟
```

- 加 `--no-dialog` 只印文字、不跳視窗。
- 監看資料夾也可以用環境變數 `DLQ_FOLDER` 指定。
- `watch` 啟動時先檢查資料夾裡原有的檔案（合成一個視窗），之後檢查新放進來的；不看子資料夾；視窗關掉後才會檢查下一個。
- 同一個資料夾同時只能有一個監看。停止：在「監看中」視窗按「停止監看」或關掉那個視窗；用指令啟動、沒有視窗按鈕的，按 Ctrl+C 或關掉監看的黑色視窗。
- 「監看中」視窗按「最小化」會收到右下角通知區（工作列上不留），繼續監看。左鍵點圖示叫回視窗；右鍵有「開啟視窗」「停止監看」。結果視窗開著的時候，通知區的點擊要等關掉它才有反應；這時按最小化，也要等結果視窗關掉才收進通知區。通知區放不上圖示時（例如剛登入、工作列還沒好），視窗先停在工作列，每 5 秒再試一次。
- Windows 常把新圖示收在「^」裡：按「^」，把下載檢疫的圖示拖到工作列右下角時鐘旁就會一直顯示（Windows 11 也可在「設定」→「個人化」→「工作列」→「其他系統匣圖示」打開）。
- 結果視窗下方有「用沙盒開啟」按鈕；有多個檔案時先在左邊的選單挑。
- `check` 的結束碼：0 沒發現、1 注意、2 危險、3 無法執行。

## 用 Windows 沙盒開啟

沙盒是一個用完即丟的 Windows。本工具設定它：沒有網路、只能讀不能改你的檔案、不能共用剪貼簿和印表機。

- 需要專業版以上（家用版沒有），並在「開啟或關閉 Windows 功能」勾選「Windows 沙盒」。
- 每次把**那一個檔案**複製到新的暫存資料夾（`%TEMP%\dlq\`），沙盒只看得到這個副本。
- 進沙盒後會自動打開桌面的「檢疫區」資料夾。檔案不會自動執行或解壓。
- 超過 1 天的舊副本，會在下次用沙盒開啟時自動刪除；想馬上清掉，可以把 `%TEMP%\dlq\` 整個刪掉。
- 要解壓時，在沙盒裡複製到沙盒自己的桌面再解。不要把任何東西帶回電腦。

## 桌面捷徑與開機自動監看

**開機自動監看（建議用這個）**：開小視窗（雙擊 `dlq.exe`；原始碼版用 `python -m dlq` 或雙擊 `dlq_gui.pyw`），勾選「登入 Windows 時自動開始監看桌面的檢疫區」就開啟，取消勾選就關閉。如果顯示「已在工作管理員停用」或指向舊位置、設定失效，勾選框會是沒打勾的，要關掉請按「取消自動監看」。不需要系統管理員，也能在工作管理員的「啟動應用程式」停用。

- 下次登入才生效。登入後只在右下角通知區出現圖示（找不到就按「^」）；要停止，右鍵點它選「停止監看」，或左鍵叫出視窗再停。
- 之後搬動資料夾，小視窗會顯示「自動監看設定已失效」，按「更新設定」即可。
- 指令版：`python -m dlq autostart on`、`off`、`status`。
- 以前用過下面的排程腳本的人，先 `.\tools\register_autostart.ps1 -Remove`，避免開兩個。

下面是指令版的做法：

捷徑和排程會記住本資料夾的位置，請先把資料夾放到固定的地方再做；之後搬動資料夾要重做。兩支腳本都不需要系統管理員。

```powershell
.\tools\install_shortcut.ps1              # 建立桌面捷徑「下載檢疫監看」
.\tools\register_autostart.ps1            # 登入時自動監看
.\tools\register_autostart.ps1 -Remove    # 移除自動監看
```

加 `-WhatIf` 只顯示會做什麼，不實際動作。

**如果出現「因為這個系統上已停用指令碼執行」**：Windows 預設不讓 `.ps1` 執行。不想改設定的話，可以手動做到同樣的事：

1. 桌面按右鍵 →「新增」→「捷徑」，位置輸入 `python -m dlq watch`，名稱「下載檢疫監看」。
2. 在捷徑上按右鍵 →「內容」，「開始位置」填本資料夾的完整路徑，「執行」選「最小化」。
3. 開機自動監看：按 Win+R 輸入 `shell:startup`，把桌面捷徑複製一份進去。要取消就刪掉那一份。

## 一定要做：讓 Windows 顯示副檔名

檔案總管 →「檢視」→「顯示」→ 勾選「副檔名」。
沒勾的話，`報告.pdf.exe` 會顯示成 `報告.pdf`。
捷徑檔（`.lnk`、`.url`）即使勾了也**不會**顯示副檔名，要看圖示左下角有沒有小箭頭。

## 試用

做一個無害的假檔案（內容只是一行文字）來看結果：

```powershell
python -c "import zipfile; z=zipfile.ZipFile('試用.zip','w'); z.writestr('發票.pdf.exe','plain text'); z.close()"
python -m dlq check 試用.zip
```

應該顯示「危險」。看完把 `試用.zip` 刪掉。

## 測試

```powershell
python -m unittest -v
```

## 更新歷史

| 日期 | 版本 | 做了什麼 | 還沒做 |
|---|---|---|---|
| 2026-12-31 | v1.0.0（915ec73） | 一般人可下載的 Windows 版：雙擊開小視窗、把檔案拖到程式上就檢查、登入時自動監看（勾選框）、圖示、打包腳本與第三方授權聲明 | Mac 版；程式碼簽章（第一次開啟會跳 Windows 警告） |
| 2026-12-31 | 初版（5d34e5c） | 不解壓先查壓縮檔裡的可疑檔案，可用 Windows 沙盒開啟 | — |

退回上一版：`git revert 915ec73`

## 授權

[MIT](LICENSE)

## 作者

linowen

- 作品集：https://portfolio.linowen.com
- 接案者工具箱：https://labor.linowen.com
