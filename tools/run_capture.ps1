# 一次成型：抓真机登录全过程（无 root、无 cmdq、无内存扫描）
#
# 用法（PC 上跑）：
#     powershell -ExecutionPolicy Bypass -File E:\pvz2\project\reverse\run_capture.ps1
#
# 它会：
#   1) 等手机连上 adb
#   2) 清掉上次残留的 http_proxy（避免手机连不上网）
#   3) adb reverse tcp:8888 -> PC 的 8888（走 USB，不依赖 WiFi 网段）
#   4) 把手机的全局 HTTP 代理指到 127.0.0.1:8888
#   5) 等你手动操作：打开游戏 -> 登录 -> 打开潘妮小店 -> 随便点两下 -> 退出游戏
#   6) 结束后自动清代理，并打印抓到的请求清单

param(
    [int]$WaitMinutes = 20,
    [string]$Serial = ""
)

$ErrorActionPreference = "Continue"
$adb = "E:\pvz2\tools\platform-tools\adb.exe"
if (-not (Test-Path $adb)) { Write-Host "找不到 adb: $adb"; exit 1 }

function A {
    param([Parameter(ValueFromRemainingArguments = $true)]$a)
    if ($Serial) { & $adb -s $Serial @a } else { & $adb @a }
}

Write-Host "== 1) 等待设备 ==" -ForegroundColor Cyan
& $adb start-server 2>&1 | Out-Null
$dev = ""
for ($i = 0; $i -lt 120; $i++) {
    $out = (& $adb devices) -join "`n"
    $m = [regex]::Matches($out, "(?m)^(\S+)\s+device$")
    if ($m.Count -gt 0) { $dev = $m[0].Groups[1].Value; break }
    Start-Sleep -Seconds 2
}
if (-not $dev) { Write-Host "没等到设备（手机还在重启？先让它稳定下来再跑）" -ForegroundColor Red; exit 2 }
if (-not $Serial) { $Serial = $dev }
Write-Host "设备: $Serial" -ForegroundColor Green

Write-Host "== 2) 清理残留代理 ==" -ForegroundColor Cyan
A shell "settings put global http_proxy :0" | Out-Null
A reverse --remove-all 2>&1 | Out-Null

Write-Host "== 3) 确保 PC 端代理在跑 ==" -ForegroundColor Cyan
$listening = (Test-NetConnection -ComputerName 127.0.0.1 -Port 8888 -InformationLevel Quiet -WarningAction SilentlyContinue)
if (-not $listening) {
    Write-Host "8888 没在监听，尝试拉起 proxysniff.py ..." -ForegroundColor Yellow
    Start-Process -FilePath "python" -ArgumentList "E:\pvz2\project\reverse\proxysniff.py --port 8888" -WindowStyle Hidden
    Start-Sleep -Seconds 3
}
$listening = (Test-NetConnection -ComputerName 127.0.0.1 -Port 8888 -InformationLevel Quiet -WarningAction SilentlyContinue)
if (-not $listening) { Write-Host "代理没起来，先手动跑: python E:\pvz2\project\reverse\proxysniff.py" -ForegroundColor Red; exit 3 }
Write-Host "代理 OK: 本机 8888" -ForegroundColor Green

Write-Host "== 4) USB 反向转发 + 设置代理 ==" -ForegroundColor Cyan
A reverse "tcp:8888" "tcp:8888" | Out-Null
Start-Sleep -Milliseconds 500
A shell "settings put global http_proxy 127.0.0.1:8888" | Out-Null
$cur = A shell "settings get global http_proxy"
Write-Host "手机 http_proxy = $cur" -ForegroundColor Green

# 用一个绝对不存在的域探一下代理是否被系统层接管（不碰游戏服务器）
Write-Host "== 5) 代理连通性自检 ==" -ForegroundColor Cyan
$t = A shell "command -v curl >/dev/null 2>&1 && curl -s -o /dev/null -w '%{http_code}' --max-time 8 http://cloudpvz2android.ditwan.cn/index.php || echo nocurl"
Write-Host "手机侧 curl 返回: $t （有数字即代表流量已过代理）"

Write-Host ""
Write-Host "==================================================" -ForegroundColor Yellow
Write-Host " 现在请在手机上按顺序操作（不着急，慢慢来）：" -ForegroundColor Yellow
Write-Host "   1. 打开《植物大战僵尸2》（不要清数据、不要切账号）" -ForegroundColor Yellow
Write-Host "   2. 正常点「登录」，等进入主界面" -ForegroundColor Yellow
Write-Host "   3. 打开「潘妮小店 / 商店」，随便点两下" -ForegroundColor Yellow
Write-Host "   4. 再回主界面停 5 秒，然后退出游戏" -ForegroundColor Yellow
Write-Host "   做完之后回到这个窗口按回车，我会收尾" -ForegroundColor Yellow
Write-Host "==================================================" -ForegroundColor Yellow

$deadline = (Get-Date).AddMinutes($WaitMinutes)
$logPath = "E:\pvz2\local\proxy\flows.jsonl"
$shown = 0
while ((Get-Date) -lt $deadline) {
    if (Test-Path $logPath) {
        $lines = @(Get-Content $logPath -Encoding UTF8)
        if ($lines.Count -gt $shown) {
            for ($i = $shown; $i -lt $lines.Count; $i++) {
                try {
                    $o = $lines[$i] | ConvertFrom-Json
                    if ($o.kind -eq "req") {
                        Write-Host ("  [{0}] {1}  eu={2}" -f $o.req, $o.path, $o.eu) -ForegroundColor Gray
                    }
                } catch { }
            }
            $shown = $lines.Count
        }
    }
    if ([Console]::KeyAvailable) {
        $k = [Console]::ReadKey($true)
        if ($k.Key -eq "Enter") { break }
    }
    Start-Sleep -Seconds 2
}

Write-Host "== 6) 收尾：清代理 ==" -ForegroundColor Cyan
A shell "settings put global http_proxy :0" | Out-Null
A reverse --remove-all 2>&1 | Out-Null
Write-Host "手机 http_proxy = $(A shell 'settings get global http_proxy')"

Write-Host "== 抓到的请求统计 ==" -ForegroundColor Cyan
if (Test-Path $logPath) {
    $rows = @(Get-Content $logPath -Encoding UTF8 | ForEach-Object { try { $_ | ConvertFrom-Json } catch {} })
    $reqs = $rows | Where-Object { $_.kind -eq "req" }
    Write-Host ("共 {0} 条请求" -f $reqs.Count)
    $reqs | Group-Object req | Sort-Object Count -Descending |
        ForEach-Object { Write-Host ("  {0,-8} x{1}" -f $_.Name, $_.Count) }
    $eu = $reqs | Where-Object { $_.eu } | Select-Object -First 5
    if ($eu) { Write-Host "有 eu 头的请求样例:" -ForegroundColor Green; $eu | ForEach-Object { Write-Host ("  {0} eu={1}" -f $_.req, $_.eu) } }
    else { Write-Host "整批请求都没有 eu 头" -ForegroundColor Yellow }
}
Write-Host "日志: $logPath" -ForegroundColor Green
