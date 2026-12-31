# 在桌面建立「下載檢疫監看」捷徑。雙擊後開始監看小視窗選過的資料夾（沒選過是桌面的「檢疫區」）。
# 要移除：直接刪掉桌面上的捷徑。
[CmdletBinding(SupportsShouldProcess = $true)]
param()
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$python = & python -c "import sys; print(sys.executable)"
if (-not $python) { throw '找不到 python，請先安裝 Python 3.10 以上。' }
$link = Join-Path ([Environment]::GetFolderPath('Desktop')) '下載檢疫監看.lnk'

if ($PSCmdlet.ShouldProcess($link, '建立桌面捷徑')) {
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    $shortcut.TargetPath = $python
    $shortcut.Arguments = '-m dlq watch'
    $shortcut.WorkingDirectory = $repo
    $shortcut.WindowStyle = 7   # 最小化：關掉那個視窗就停止監看
    $shortcut.Description = '下載檢疫：監看選定的資料夾（預設桌面的檢疫區）'
    $shortcut.Save()
    Write-Host "已建立：$link"
}
