# 把下載檢疫打包成 dlq.exe 並壓成 zip。可重跑。
# 需要先有裝好 PyInstaller 的 Python（本腳本不安裝任何東西）。
# 用法（在專案任何位置）：.\tools\build_exe.ps1 -Python C:\venv\Scripts\python.exe
param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$zip = 'dist\download-quarantine-windows.zip'
Push-Location $repo
try {
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $repo 'build\cache'
    # PyInstaller 把進度寫到 stderr；Windows PowerShell 5.1 在 Stop 模式下會當成錯誤而中斷，
    # 所以這一段暫時改成 Continue，改用結束碼判斷成敗。
    $ErrorActionPreference = 'Continue'
    & $Python -m PyInstaller --noconfirm --clean `
        --onedir --windowed --noupx --name dlq `
        --icon assets/icon/icon-a.ico `
        --add-data "assets/icon;assets/icon" `
        --distpath dist --workpath build/work `
        dlq_gui.pyw 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "PyInstaller 失敗（結束碼 $code）" }

    # 授權聲明和各元件的授權原文一起放進 zip
    Copy-Item LICENSE, THIRD_PARTY_NOTICES.md -Destination dist\dlq
    New-Item -ItemType Directory -Force dist\dlq\licenses | Out-Null

    $base = & $Python -c "import sys; print(sys.base_prefix)"
    Copy-Item (Join-Path $base 'LICENSE.txt') dist\dlq\licenses\Python-LICENSE.txt
    Copy-Item (Join-Path $base 'tcl\tk8.6\license.terms') dist\dlq\licenses\Tk-license.terms
    # Tcl-license
    $tclTerms = Join-Path $base 'tcl\tcl8.6\license.terms'
    if (Test-Path $tclTerms) {
        Copy-Item $tclTerms dist\dlq\licenses\Tcl-license.terms
    } else {
        # 官方 Windows 版 Python 沒附這個檔，Tcl 的授權全文收在 LICENSE.txt（Tk 那段之前）
        $all = Get-Content (Join-Path $base 'LICENSE.txt') -Raw -Encoding UTF8
        $head = 'This software is copyrighted by the Regents'
        $found = [regex]::Match($all, "(?s)$head.*?(?=$head)")
        if (-not $found.Success -or $found.Value -match 'Apple Inc') { throw '找不到 Tcl 的授權文字' }
        Set-Content dist\dlq\licenses\Tcl-license.terms -Value $found.Value -Encoding utf8
    }
    # /Tcl-license
    $copying = & $Python -c "from importlib.metadata import files; print(next(f.locate() for f in files('pyinstaller') if f.name == 'COPYING.txt'))"
    if ($LASTEXITCODE -ne 0) { throw '找不到 PyInstaller 的 COPYING.txt' }
    Copy-Item $copying dist\dlq\licenses\PyInstaller-COPYING.txt

    if (Test-Path $zip) { Remove-Item $zip }
    Compress-Archive -Path dist\dlq\* -DestinationPath $zip
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
    Write-Host "完成：$zip"
    Write-Host "SHA-256：$hash"
}
finally {
    Pop-Location
}
