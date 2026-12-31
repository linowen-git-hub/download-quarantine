# 登入 Windows 時自動開始監看（工作排程器，目前使用者、不需系統管理員）。
# 要移除：同一支腳本加 -Remove。
[CmdletBinding(SupportsShouldProcess = $true)]
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$name = 'DownloadQuarantine_Watch'

if ($Remove) {
    if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) {
        Write-Host "沒有名為 $name 的排程，不用移除。"
        return
    }
    if ($PSCmdlet.ShouldProcess($name, '停止並移除排程')) {
        Stop-ScheduledTask -TaskName $name
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        Write-Host "已移除排程：$name"
    }
    return
}

$repo = Split-Path -Parent $PSScriptRoot
$python = & python -c "import sys; print(sys.executable)"
if (-not $python) { throw '找不到 python，請先安裝 Python 3.10 以上。' }
$user = "$env:USERDOMAIN\$env:USERNAME"

if ($PSCmdlet.ShouldProcess($name, "註冊登入時啟動的排程（$user）")) {
    $action = New-ScheduledTaskAction -Execute $python -Argument '-m dlq watch' -WorkingDirectory $repo
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    # ExecutionTimeLimit 0：不要三天後被排程器自動結束
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description '下載檢疫：登入時開始監看選定的資料夾（預設桌面的檢疫區）' -Force | Out-Null
    Write-Host "已註冊排程：$name（下次登入時啟動）"
}
