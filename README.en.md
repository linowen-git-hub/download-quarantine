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
- Web code: warns about `html` and `svg` files containing code that would run.
- Paths that would extract outside your folder or into startup locations, abnormal expansion after extraction, password protection.
- Watches a folder and checks files as they arrive; can open a file in Windows Sandbox instead.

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

Requires Windows and Python 3.10 or later (the result window uses the built-in tkinter). No packages to install.

On the [project page](https://github.com/owen0055494-code/download-quarantine) choose "Code" then "Download ZIP", extract it and open PowerShell in that folder.

## Usage

Run these in the project folder.

```powershell
python -m dlq check "C:\path\to\file.zip"    # check one file
python -m dlq watch                          # watch the 檢疫區 folder on your Desktop
python -m dlq watch --folder "D:\inbox"      # watch another folder
python -m dlq sandbox "C:\path\to\file.zip"  # open in Windows Sandbox
```

- `--no-dialog` prints text only, without a window.
- The watched folder can also be set with the `DLQ_FOLDER` environment variable.
- `watch` first checks files already in the folder (one combined window), then new ones. Subfolders are not watched. The next file is checked after you close the window.
- Only one watcher can run per folder. Stop it with Ctrl+C or by closing its console window.
- The result window has a button (用沙盒開啟) to open the file in the sandbox.
- `check` exit codes: 0 nothing found, 1 caution, 2 danger, 3 could not run.

## Windows Sandbox

Windows Sandbox is a disposable copy of Windows. This tool configures it with no network, read-only access to the file, and no clipboard or printer sharing.

- It requires Windows Pro or higher (not available on Home). Enable "Windows Sandbox" under "Turn Windows features on or off".
- Each run copies **that one file** to a new temporary folder (`%TEMP%\dlq\`); the sandbox sees only that copy.
- The sandbox opens the folder on its desktop. Nothing is run or extracted automatically.
- Copies and config files are not deleted automatically; you can delete `%TEMP%\dlq\` afterwards.
- To extract, copy the file to the sandbox's own desktop first. Don't bring anything back to your computer.

## Desktop shortcut and autostart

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

## License

[MIT](LICENSE)

## Author

linowen

- Portfolio: https://portfolio.linowen.com
- Freelancer toolbox: https://labor.linowen.com
