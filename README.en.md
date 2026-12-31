# download-quarantine

[繁體中文](README.md)

Got a strange or suspicious archive? **Don't extract it yet.** This tool shows what is inside first.
It reads the archive's file list, and looks inside web and Office files in memory for scripts or macros.
It does not extract to disk, run anything, connect to the network, or upload any data.

The interface and messages are in Traditional Chinese only.

## What it does

- Flags executable files inside archives (`.exe`, `.bat`, `.js`, `.iso` and others).
- Disguised shortcuts: flags `.lnk` and `.url`, whose icons can pose as folders or documents.
- Fake names: double extensions (`invoice.pdf.exe`), long runs of spaces that push the extension out of sight, text-direction override characters.
- Macros: a `.docx`, `.xlsx` or `.pptx` that hides a macro is marked dangerous.
- When the only suspicious things in a `.zip`, `.7z` or `.rar` are programs or installers (`.exe`, `.msi`, `.msix`, `.appx`, `.dll` and the like; nested archives do not matter), it is still marked dangerous, but the closing advice says the tool cannot tell whether it is legitimate software: delete it if someone sent it or told you to install it; consider using it only if you already meant to install it and downloaded it from the official address.
- Web code: warns about `html` and `svg` files containing code that would run.
- Paths that would extract outside your folder or into startup locations, abnormal expansion after extraction, password protection.
- Watches a folder and checks newly downloaded files and newly extracted folders as they appear; it can watch your Downloads folder directly; can open a file in Windows Sandbox instead.

## Limitations (read first)

- **This is not antivirus.** "Nothing found" does not mean safe. A PDF or Office file with a normal name can still be malicious.
- **Contents of password-protected archives cannot be seen**; if file names are encrypted too, nothing can be seen.
- Archives nested inside archives are not opened; only the outer layer is checked.
- Only web files (html, svg and similar) and newer Office formats have their contents checked. Malicious content in PDFs, images and other files is not detected.
- Web code is matched against common patterns; deliberately rewritten code may be missed.
- For 7z and rar only file names are visible; web and Office files inside them are reported as content not checked.
- Results rely on the names and sizes in the file list. A deliberately malformed archive may extract to something different from its list.
- 7z and rar require 7-Zip (`C:\Program Files\7-Zip\7z.exe`); without it the format is reported as cannot be checked.

## Install

Requires Windows. Pick one of two ways.

### Most people: the packaged program (no Python needed)

1. Download [download-quarantine-windows.zip](https://github.com/linowen-git-hub/download-quarantine/releases/latest/download/download-quarantine-windows.zip).
2. Right-click the zip and choose "Extract All". Keep the whole folder together; do not move `dlq.exe` out on its own.
3. Double-click `dlq.exe`.
4. The first time, Windows shows "Windows protected your PC" (the program has no paid code signature): click "More info", then "Run anyway".
   This program has no paid code signature, so the publisher shows as unknown. Click "Run anyway" only if you are sure you downloaded it from this project's [GitHub Releases page](https://github.com/linowen-git-hub/download-quarantine/releases/latest) and have checked it against the SHA-256 on that page as described below; delete any copy obtained elsewhere.

**Check that the download was not replaced (recommended):** open PowerShell in the folder holding the zip and run the line below.
The result must match the SHA-256 on the [Releases page](https://github.com/linowen-git-hub/download-quarantine/releases/latest) exactly; if it differs, do not run it.

```powershell
Get-FileHash .\download-quarantine-windows.zip -Algorithm SHA256
```

Licenses of third-party components inside the exe: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

### Python users: the source code

Requires Python 3.10 or later (the result window uses the built-in tkinter). No packages to install.
On the [project page](https://github.com/linowen-git-hub/download-quarantine) choose "Code" then "Download ZIP", extract it and open PowerShell in that folder.

## Usage

Easiest: run `python -m dlq` with no arguments (or double-click the packaged program) to get a small window with buttons for checking a file or watching a folder. The default is the 檢疫區 folder on your Desktop; 監看「下載」 (Downloads) or 選其他資料夾 (another folder) changes it. The choice is remembered (`%APPDATA%\download-quarantine\settings.json`) and also used by watch-at-sign-in. Passing just file paths (or dragging files onto `dlq.exe`) checks them; several files share one result window.

Run these in the project folder.

```powershell
python -m dlq check "C:\path\to\file.zip"    # check one file
python -m dlq watch                          # watch the folder chosen in the window (default: 檢疫區 on your Desktop)
python -m dlq watch --window                 # same, with a window (--minimized: start in the tray)
python -m dlq watch --folder "D:\inbox"      # watch another folder
python -m dlq sandbox "C:\path\to\file.zip"  # open in Windows Sandbox
```

- `--no-dialog` prints text only, without a window.
- The watched folder can also be set with the `DLQ_FOLDER` environment variable.
- **Only files and folders that newly appear in the watched folder are checked (for example a downloaded archive or an extracted folder); files added or changed inside a subfolder that was already there are not covered.** Also not covered: files added to or changed in a new folder more than 10 minutes after its first result; a file replaced by one with the same size, modification time and creation time (contents are not compared); files beyond 50,000 in a new folder and link targets; and, in Downloads, files present before the first watch (also if the record of seen files is damaged or deleted). A top-level file replaced under the same name is checked again.
- The first time a folder is watched, the files already in it are checked (one combined window). Exception: in Downloads, files downloaded before watching started are not checked; use 選一個檔案檢查 (check a file) for those.
- What has been seen is remembered (`%APPDATA%\download-quarantine\seen-….json`), so files that arrive while the watcher is off are checked at the next start.
- The next file is checked after you close the window.
- A new folder is scanned completely (up to 50,000 files) into one window; links are not followed, and anything unreadable or beyond the limit is listed as not checked. For 10 minutes after the first result the folder is still watched, so files that appear or change later (for example after extraction stalls on a prompt) are checked as a follow-up, at least 30 seconds apart. If the watcher stops, or you sign out or restart, within those 10 minutes, the whole folder is checked again next time (you may see repeated results). A folder that keeps changing is reported after at most 60 seconds with the parts that are stable.
- Only one watcher can run per folder. Stop it with the 停止監看 button in the watcher window (or close that window); a watcher started from the command line without a window stops with Ctrl+C or by closing its console window.
- Minimizing the watcher window sends it to the notification area (bottom right, nothing left on the taskbar) and it keeps watching. Left-click the icon to bring the window back; right-click for 開啟視窗 (open window) and 停止監看 (stop watching). While a result window is open, clicks on the icon take effect after you close it, and a window minimized then moves to the notification area only after that. If the icon cannot be added (for example right after sign-in, before the taskbar is ready), the window stays on the taskbar and retries every 5 seconds.
- Windows often hides new icons behind the "^" button: click "^" and drag the icon next to the clock to keep it visible (on Windows 11 also under Settings, Personalization, Taskbar, Other system tray icons).
- The result window has a button (用沙盒開啟) to open the file in the sandbox.
- `check` exit codes: 0 nothing found, 1 caution, 2 danger, 3 could not run.

## Windows Sandbox

Windows Sandbox is a disposable copy of Windows. This tool configures it with no network, read-only access to the file, and no clipboard or printer sharing.

- It requires Windows Pro or higher (not available on Home). Enable "Windows Sandbox" under "Turn Windows features on or off".
- Each run copies **that one file** to a new temporary folder (`%TEMP%\dlq\`); the sandbox sees only that copy.
- The sandbox opens the folder on its desktop. Nothing is run or extracted automatically.
- Copies older than one day are removed the next time you open something in the sandbox; to clear them now, delete `%TEMP%\dlq\`.
- To extract, copy the file to the sandbox's own desktop first. Don't bring anything back to your computer.

## Desktop shortcut and autostart

**Start at sign-in (recommended):** open the small window (double-click `dlq.exe`; from source, `python -m dlq` or `dlq_gui.pyw`) and tick 「登入 Windows 時自動開始監看「…」」 (it shows the chosen folder); untick to turn it off. If the window says it was disabled in Task Manager, or that the setting is out of date, the box is unticked; press 取消自動監看 to remove it. No administrator rights needed, and it can also be disabled in Task Manager under Startup apps.

- Takes effect at the next sign-in. It then shows only as an icon in the notification area (look behind "^" if you don't see it); to stop it, right-click the icon and choose 停止監看, or left-click to open the window first.
- If you move the folder, the small window says the setting is no longer valid; press 更新設定.
- Command line: `python -m dlq autostart on`, `off`, `status`.
- If you used the scheduled-task script below before, run `.\tools\register_autostart.ps1 -Remove` first to avoid two watchers.

Script-based alternative:

The shortcut and scheduled task remember the project folder's location, so put the folder somewhere permanent first. Neither script needs administrator rights.

```powershell
.\tools\install_shortcut.ps1              # create a desktop shortcut
.\tools\register_autostart.ps1            # start watching at sign-in
.\tools\register_autostart.ps1 -Remove    # remove autostart
```

Add `-WhatIf` to see what would happen without doing it.

If PowerShell says running scripts is disabled and you don't want to change that setting, create a shortcut manually with the target `python -m dlq watch`, set "Start in" to the project folder and "Run" to minimized. For autostart, copy that shortcut into the folder opened by `shell:startup`.

## Show file extensions in Windows

In File Explorer choose View, Show, and tick "File name extensions". Otherwise `report.pdf.exe` appears as `report.pdf`.
Shortcut files (`.lnk`, `.url`) **do not** show their extension even then; look for the small arrow on the icon.

## Try it

Make a harmless fake file (its content is just a line of text):

```powershell
python -c "import zipfile; z=zipfile.ZipFile('demo.zip','w'); z.writestr('invoice.pdf.exe','plain text'); z.close()"
python -m dlq check demo.zip
```

It should report danger (危險). Delete `demo.zip` afterwards.

## Tests

```powershell
python -m unittest -v
```

## Changelog

| Date | Version | Changes | Not yet |
|---|---|---|---|
| 2026-12-31 | unreleased (d519b3b) | Program advice now asks who told you to install it and who the publisher is (no installer guessing); watch mode checks top-level new files and whole new extracted folders, keeps following a new folder for 10 minutes, and rechecks it after a restart or kill; remembers checked files | New exe not built, no Release yet; new files inside pre-existing subfolders are not checked; window mode not tested on a real desktop |
| 2026-12-31 | v1.1.0 (23abce4) | The watch window can live in the notification area: minimizing and watch-at-sign-in leave only a tray icon; left-click restores, right-click opens or stops watching; falls back to the taskbar if Windows drops the icon | macOS build; code signing; restoring from the icon when run as administrator is untested |
| 2026-12-31 | v1.0.0 (915ec73) | Downloadable Windows build: double-click window, drag files onto the program to check them, watch at sign-in (checkbox), icon, build script and third-party notices | macOS build; code signing (Windows shows a warning on first launch) |
| 2026-12-31 | Initial (5d34e5c) | List suspicious files in archives without extracting; open in Windows Sandbox | — |

Revert: `git revert 23abce4`

## License

[MIT](LICENSE)

## Author

linowen

- Portfolio: https://portfolio.linowen.com
- Freelancer toolbox: https://labor.linowen.com
