# 速查卡 —— 一页纸

## 前提
- 手机：vivo Y75 / PD1718 / Android 7.1.1
- 电脑：Windows + adb 在 PATH 里
- 手机：USB 调试已开，屏幕已解锁

## 三步

```
1. adb reboot          然后等 60 秒   ← 必须！否则 cmdq 驱动是坏的
2. cd scripts
   root.bat
3. 看输出里有没有  getuid=0
```

## 看到这些就说明成功了

```
matched task=0xffffffc02c0ac000
patched cred 0xffffffc05b114280
getuid=0 geteuid=0
```

## 报错对照表

| 报错 | 原因 | 解法 |
|---|---|---|
| `cmdq driver is UNHEALTHY` | 驱动被跑坏了 | **重启手机**，等 60 秒 |
| `errno=14 (Bad address)` | 同上 | 同上 |
| `errno=25 (Not a typewriter)` | ioctl 命令号错 | 用本包自带的 proot，别自己编译旧版 |
| `No device found` | USB 没连/没授权 | 解锁屏幕，重新插线，看手机弹窗点允许 |
| `elevation FAILED` | 匹配不到自己 | 重启重跑；若持续失败说明机型不对 |
| 手机黑屏 | 内核 panic | 长按电源键 10 秒强制重启 |

## 跑命令

```
root.bat "id; ls /data/data"
```

## 关键认知

- 这是**临时 root**，进程退出就没了，重启也没了
- **没有 su**，别的 App 拿不到 root
- 每次要用就重跑 `root.bat`
- 每跑几次 cmdq 就会坏，得重启

## 本机实测参数（换机型要重测）

```
comm 偏移         0x620
tasks 偏移        0x368
cred 指针偏移     0x490
pid 偏移          0x460 附近
init_task         0xffffff800936ed30
selinux_enforcing 0xffffff800967867c
EXEC_COMMAND      0x41107803
ALLOC_WRITE_ADDR  0x40087807

image 区:   phys = va - 0xffffff8008080000 + 0x40080000
linear map: phys = va - 0xffffffc000000000 + 0x40000000
```
