# 一键流程：冷启动后抓会话串 + 抓一份会话密文
# 用法（手机冷启动即关机再开机后）：
#   powershell -ExecutionPolicy Bypass -File E:\pvz2\project\reverse\one_shot.ps1
# 前提：cmdq 只有冷启动后的头一两次能用，所以 pt2 必须第一个跑。

param(
    [string]$Serial = "RG9DSSLJYTFMLJJF",
    [int]$LoginWait = 90
)

$ErrorActionPreference = "Continue"
$adb = "E:\pvz2\tools\platform-tools\adb.exe"
$PKG = "com.popcap.pvz2cthdbk"
$ACT = "com.popcap.pvz2cthdbk/com.popcap.pvz2cthddev.SexyAppActivity"

function AS { & $adb -s $Serial shell $args[0] }

Write-Host "== 1) 等设备 ==" -ForegroundColor Cyan
for ($i = 0; $i -lt 120; $i++) {
    $dev = (& $adb devices) -join "`n"
    if ($dev -match "$Serial\s+device") { break }
    Start-Sleep -Seconds 3
}
for ($i = 0; $i -lt 60; $i++) {
    $b = (AS "getprop sys.boot_completed") -join ""
    if ($b.Trim() -eq "1") { break }
    Start-Sleep -Seconds 3
}
Write-Host "booted" -ForegroundColor Green
Start-Sleep -Seconds 25

Write-Host "== 2) 抓包接收端 ==" -ForegroundColor Cyan
Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -like "*pcap_recv*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Remove-Item E:\pvz2\local\capture2.pcap -ErrorAction SilentlyContinue
Start-Process -FilePath "python" -ArgumentList "pcap_recv.py 12345 E:\pvz2\local\capture2.pcap" -WorkingDirectory "E:\pvz2\project\reverse" -WindowStyle Hidden
Start-Sleep -Seconds 2
& $adb -s $Serial reverse --remove-all | Out-Null
& $adb -s $Serial reverse tcp:12345 tcp:12345 | Out-Null
Write-Host "reverse ok" -ForegroundColor Green

Write-Host "== 3) 关游戏、启动 PCAPdroid 抓包 ==" -ForegroundColor Cyan
AS "am force-stop $PKG" | Out-Null
AS "am start -n com.emanuelef.remote_capture/.activities.MainActivity" | Out-Null
Start-Sleep -Seconds 4
AS "input tap 678 538" | Out-Null     # 中间的大圆 = 开始
Start-Sleep -Seconds 5
$ui = (AS "uiautomator dump /sdcard/uo.xml >/dev/null 2>&1; cat /sdcard/uo.xml") -join ""
if ($ui -match "TCP") { Write-Host "抓包已启动(见 TCP 收集器)" -ForegroundColor Green }
else { Write-Host "抓包状态未确认，继续" -ForegroundColor Yellow }
AS "input keyevent 3" | Out-Null

Write-Host "== 4) 提权 + 等游戏 ==" -ForegroundColor Cyan
AS "rm -f /data/local/tmp/.ptrace /data/local/tmp/strs.txt" | Out-Null
$cmd = "nohup /data/local/tmp/pt2 --uid 10131 --strdump /data/local/tmp/strs.txt --strmin 10 --delay $LoginWait --secs 900 >/dev/null 2>&1 &"
AS $cmd | Out-Null
Start-Sleep -Seconds 30
$log = (AS "tail -6 /data/local/tmp/.ptrace") -join "`n"
Write-Host $log
if ($log -match "uid now=10131") { Write-Host "提权成功" -ForegroundColor Green }
else { Write-Host "提权失败（cmdq 已被用过？）——需要再冷启动一次" -ForegroundColor Red }

Write-Host "== 5) 启动游戏（自动登录）==" -ForegroundColor Cyan
AS "input keyevent 224" | Out-Null
AS "am start -n $ACT" | Out-Null
Write-Host "等待 $LoginWait 秒让游戏登录..." -ForegroundColor Yellow
Start-Sleep -Seconds ($LoginWait + 30)

Write-Host "== 6) 收尾 ==" -ForegroundColor Cyan
$tail = (AS "tail -8 /data/local/tmp/.ptrace") -join "`n"
Write-Host $tail
AS "ls -l /data/local/tmp/strs.txt" | Out-Null
& $adb -s $Serial pull /data/local/tmp/strs.txt E:\pvz2\local\strs.txt 2>&1 | Out-Null
Write-Host ("strs.txt = " + (Get-Item E:\pvz2\local\strs.txt -ErrorAction SilentlyContinue).Length)
Start-Sleep -Seconds 2
Write-Host ("capture2.pcap = " + (Get-Item E:\pvz2\local\capture2.pcap -ErrorAction SilentlyContinue).Length)
