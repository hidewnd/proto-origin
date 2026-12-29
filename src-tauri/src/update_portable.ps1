param(
    [Parameter(Mandatory=$true)][string]$Directory,
    [Parameter(Mandatory=$true)][int]$ParentProcessId
)
$ErrorActionPreference = 'Stop'
$staging = $PSScriptRoot
$names = @('protoorigin.exe', 'protoorigin-mcp.exe')
Add-Type -AssemblyName System.Windows.Forms
try {
    [System.IO.File]::WriteAllText((Join-Path $staging 'ready'), 'ready')
    $parent = Get-Process -Id $ParentProcessId -ErrorAction SilentlyContinue
    if ($parent -and -not $parent.WaitForExit(120000)) {
        throw '主程序尚未退出，请退出 ProtoOrigin 后重新更新。'
    }
    # 两个程序均释放后才开始替换，MCP 桥接由 AI 客户端持有时允许用户关闭连接后重试。
    while ($true) {
        $handles = @()
        try {
            foreach ($name in $names) {
                $handles += [System.IO.File]::Open((Join-Path $Directory $name), 'Open', 'ReadWrite', 'None')
            }
            break
        } catch {
            $choice = [System.Windows.Forms.MessageBox]::Show(
                '程序文件正在使用或不可写。请关闭 ProtoOrigin 和使用 MCP 的 AI 客户端，并确认目录可写，然后点击重试。',
                'ProtoOrigin 更新', 'RetryCancel', 'Warning')
            if ($choice -ne 'Retry') { throw '更新已取消，原版本已保留。' }
        } finally {
            foreach ($handle in $handles) { $handle.Dispose() }
        }
    }
    $backedUp = @()
    $installed = @()
    try {
        foreach ($name in $names) {
            [System.IO.File]::Move((Join-Path $Directory $name), (Join-Path $staging ($name + '.old')))
            $backedUp += $name
        }
        foreach ($name in $names) {
            [System.IO.File]::Move((Join-Path $staging $name), (Join-Path $Directory $name))
            $installed += $name
        }
        # 两版 PowerShell 都会将工作目录中的方括号当成通配符，先按字面定位再传相对路径。
        Set-Location -LiteralPath $Directory
        Start-Process -FilePath (Join-Path $Directory $names[0]) -WorkingDirectory .
    } catch {
        $failure = $_
        $restoreErrors = @()
        # 先移回已装入的新程序，再恢复两份旧文件；恢复失败时保留目录和备份供用户找回。
        foreach ($name in $installed) {
            try {
                [System.IO.File]::Move((Join-Path $Directory $name), (Join-Path $staging $name))
            } catch { $restoreErrors += $_.Exception.Message }
        }
        foreach ($name in $backedUp) {
            try {
                [System.IO.File]::Move((Join-Path $staging ($name + '.old')), (Join-Path $Directory $name))
            } catch { $restoreErrors += $_.Exception.Message }
        }
        if ($restoreErrors.Count -gt 0) { throw "旧版恢复未完成，请使用暂存目录中的 .old 备份恢复。$($restoreErrors -join ' ')" }
        throw $failure
    }
    try {
        Remove-Item -LiteralPath $staging -Recurse -Force
    } catch {
        [System.Windows.Forms.MessageBox]::Show(
            "新版已启动，暂存文件清理失败。可稍后删除 $staging。",
            'ProtoOrigin 更新', 'OK', 'Warning') | Out-Null
    }
} catch {
    $message = "更新未完成。$($_.Exception.Message)`n更新记录和可用备份位于 $staging。"
    $message | Set-Content -LiteralPath (Join-Path $staging 'update-error.txt') -Encoding UTF8
    [System.Windows.Forms.MessageBox]::Show($message, 'ProtoOrigin 更新', 'OK', 'Error') | Out-Null
    exit 1
}
