# vivo Y75 (PD1718) 临时 Root 工具包

> 适用机型：**vivo Y75 / PD1718 / MT6763 (Helio P23) / Android 7.1.1**
> 原理：CVE-2020-0069（MTK cmdq 驱动任意物理内存读写）改写自身 `cred`
> 效果：**当前进程 uid/gid → 0**（进程级临时 root，重启即失效）

---

## 0. 免责与预期

| 项 | 说明 |
|---|---|
| 是否持久 | **否**。只对运行 `proot` 的那个进程及其子进程有效 |
| 是否装 su | **否**。系统里不会出现 `su`，其他 App 拿不到 root |
| 重启后 | 恢复原状（uid=2000） |
| 变砖风险 | 低。全程只读写内核内存，不碰任何分区 |
| 已验证 | 3 次独立重启后各跑一次，全部得到 `getuid=0` |

### 本包的验证状态

| 项目 | 状态 |
|---|---|
| `bin/proot` 提权成功 | ✅ 原机已多次实测 `getuid=0` |
| `bin/proot` 源码可复现 | ✅ 重新编译产物 SHA256 与 `bin/proot` 一致 |
| `bin/tr` cmdq 健康检查 | ✅ 原机实测可用 |
| `scripts/root.bat` 语法 | ✅ 已验证（adb 检测、设备检测分支正常） |
| `scripts/root.bat` 完整成功路径 | ⚠️ **未在打包后实测**（打包时手机离线）。首次使用请留意输出 |

如果 `root.bat` 在完整路径上出问题，直接手动执行 README 第 2 节的 3 条命令即可，
那 3 条命令是原机验证过的。


如果你的目标只是「改 PvZ2 存档」，**不需要这个包**，见文末附录 B。

---

## 1. 前置条件

新电脑需要：

1. **Windows**（Linux/macOS 同样可用，把 `.bat` 换成 `.sh` 即可）
2. **adb** 工具 —— 本包不含，可用 [platform-tools](https://developer.android.com/studio/releases/platform-tools)
3. 手机开启：
   - 设置 → 开发者选项 → **USB 调试**
   - 用数据线连接，电脑上执行 `adb devices` 能看到设备
4. 确认型号：
   ```bash
   adb shell getprop ro.product.model      # 应输出 vivo Y75
   adb shell getprop ro.build.version.release   # 应输出 7.1.1
   ```

> ⚠️ **仅适用于这个型号 + 这个内核**。所有偏移量都是在这台机器上实测的，
> 换机型会导致内核 panic。

---

## 2. 快速开始（3 步）

### 第 1 步：重启手机

**必须做。** cmdq 驱动被反复调用后会进入 `EFAULT` 状态，只能靠重启恢复。

```bash
adb reboot
# 等约 60 秒，直到 adb devices 能重新看到设备
```

### 第 2 步：推送文件

```bash
adb push bin\proot  /data/local/tmp/proot
adb push bin\tr     /data/local/tmp/tr
adb shell "chmod 755 /data/local/tmp/proot /data/local/tmp/tr"
```

### 第 3 步：检查 + 提权

```bash
# 3.1 先查 cmdq 驱动健康（关键！）
adb shell "cd /data/local/tmp && ./tr"
# 期望看到: [t] read OK, size=2048  和  found 'swapper/' at offset 0x620
# 如果看到 FAILED -> 回到第 1 步重启

# 3.2 提权
adb shell "cd /data/local/tmp && rm -f .probe && ./proot"
# 期望最后一行: getuid=0 geteuid=0

# 3.3 查看结果
adb shell "cat /data/local/tmp/.probe"
```

成功输出长这样：

```
start pid=5681 uid=2000 comm=proot
comm_off=620
matched task=0xffffffc02c0ac000
patched cred 0xffffffc05b114280
selinux write=1
getuid=0 geteuid=0
```

`getuid=0` 就是成功了。这是 `syscall(174)` 裸系统调用返回的，不是 glibc 缓存。

---

## 3. 执行 root 命令

`proot` 只负责提权，提权完就退出。要在 root 身份下跑命令，用 `rootcmd`：

```bash
adb push bin\rootcmd /data/local/tmp/rootcmd
adb shell "chmod 755 /data/local/tmp/rootcmd"

# 用法: rootcmd '<要执行的命令>'   输出写到 /data/local/tmp/.rc_out
adb shell "cd /data/local/tmp && ./rootcmd 'id; ls /data/data | head -5'"
adb shell "cat /data/local/tmp/.rc_out"
```

> 注意：由于 SELinux 域仍是 `u:r:shell:s0`，`uid=0` 只突破了 DAC 权限，
> 部分 SELinux 限制仍然存在。`selinux write=1` 那一行表示已经尝试把
> `selinux_enforcing` 置 0，但 permissive 后进程可能不稳定。

---

## 4. 实测参数表（换机型必须重新测）

### 4.1 内核关键偏移

| 名称 | 偏移 | 说明 |
|---|---|---|
| `task_struct.comm` | `0x620` | 进程名，16 字节 |
| `task_struct.tasks` | `0x368` | 任务链表 list_head |
| `task_struct.cred` | `0x490` | 指向 cred 结构的指针 |
| `task_struct.pid` | `0x460` 附近 | 用于精确匹配自身 |
| `cred.usage` | `+0x00` | 引用计数 |
| `cred.uid` | `+0x04` | 8 个 id 字段从这里开始 |
| `cred.securebits` | `+0x24` | |
| `cred.cap_inheritable` | `+0x28` | |
| `cred.cap_permitted` | `+0x30` | |
| `cred.cap_effective` | `+0x38` | |
| `cred.cap_bset` | `+0x40` | |

**cred 8 个 id 字段顺序**（都是 u32，共 32 字节）：
```
uid gid suid sgid euid egid fsuid fsgid
```
全部清零即 uid=0。

### 4.2 内核虚拟地址

| 名称 | 地址 |
|---|---|
| `init_task` | `0xffffff800936ed30` |
| `init_cred` | `0xffffff8009377bb8` （运行时扫描得到，可能变化） |
| `selinux_enforcing` | `0xffffff800967867c` |
| `_stext` | `0xffffff8008082000` |

### 4.3 VA → PA 映射（两套，不能混用）

```
内核 image 区 (VA 0xffffff80_xxxxxxxx):
    phys = va - 0xffffff8008080000 + 0x40080000

linear map 区 (VA 0xffffffc0_xxxxxxxx)  ← task_struct 在这里:
    phys = va - 0xffffffc000000000 + 0x40000000
```

> **这是整个项目最容易踩的坑。** `init_task` 在 image 区，
> 进程的 `task_struct` 在 linear map 区。用错公式读出来全是垃圾。

### 4.4 cmdq ioctl 命令号

| 用途 | 命令号 |
|---|---|
| `EXEC_COMMAND` | `0x41107803` （结构体 272 字节） |
| `ALLOC_WRITE_ADDRESS` | `0x40087807` |
| `FREE_WRITE_ADDRESS` | `0x40087808` |

> 用标准 `_IOW('x', 3, struct cmdqCommandStruct)` 宏会算出 `0x40a87803`，
> **本机内核要 `0x41107803`**。差一个字节就返回 `ENOTTY`。
> 该值从 r20 版 mtk-su 的 ioctl 序列里抓出来的。

### 4.5 设备节点

```
-rw-r--r-- 1 root   root      /proc/mtk_cmdq     ← shell 能 open，用这个
crw-r----- 1 system system    /dev/mtk_cmdq      ← shell 打不开
crw-rw-rw- 1 system graphics  /dev/ion           ← 分配 DMA buffer 用
```

---

## 5. 故障排查

### 症状：`[t] EXEC_COMMAND ioctl ret=-1 errno=25 (Not a typewriter)`

**原因**：ioctl 命令号里的结构体 size 不对。

**修复**：确认 `include/mtk.hpp` 里是硬编码的 `0x41107803UL`，不是 `_IOW` 宏。

---

### 症状：`[t] EXEC_COMMAND ioctl ret=-1 errno=14 (Bad address)`

**原因**：cmdq 驱动已损坏（连续多轮 ioctl 后进入 EFAULT）。

**修复**：**重启手机**，等 60 秒，再跑。这是最常见的问题，不要试图绕过。

判断方法：跑 `./tr`，如果输出 `FAILED` 就是驱动坏了。

---

### 症状：读到 `)[PHY layout]kernel` 这种内核日志文本

**原因**：VA→PA 映射公式错了，读到了错误位置。

**修复**：检查 `PAGE_OFFSET` / `PHYS_OFFSET`。本机是：
```c
#define PAGE_OFFSET 0xffffff8008080000ull
#define PHYS_OFFSET 0x40080000ull
```
注意是 `0xffffff8008080000`（有 `0808`），不是 `0xffffff8008000000`。差 `0x80000`。

---

### 症状：patch 完 cred 但 `getuid()` 还是 2000

可能原因：

1. **匹配到了错误的进程**。`comm` 匹配可能撞到同名进程
   → 必须 **pid + comm 双重验证**（`proot` 里已经这么做了）
2. **读的是缓存** → 用 `syscall(174)` 而不是 glibc 的 `getuid()`
3. **cmdq 已坏，读到的全是旧数据** → 重启后重跑

---

### 症状：`Segmentation fault`

老的 bug，已修复。原因有两个，如果你的版本还有：

1. `(uint32_t)` 强转 64 位指针 → 改 `(uintptr_t)`
2. `get_kern_ptr_size()` 返回 4 → 应该返回 8

---

### 症状：内核 panic / 手机黑屏

长按电源键 10 秒强制重启。本项目所有实验都不会改分区，重启即可恢复。

---

## 6. 重新编译

### 6.1 需要 Android NDK

下载 [NDK r27d](https://developer.android.com/ndk/downloads)，解压到任意位置。

### 6.2 编译命令

```powershell
$ndk  = "C:\path\to\android-ndk-r27d"
$bin  = "$ndk\toolchains\llvm\prebuilt\windows-x86_64\bin"
$cc   = "$bin\aarch64-linux-android21-clang++.cmd"

# proot (提权 + 探测)
$a = @('-std=c++20','-O2','-Iinclude','-o','proot',
       'src/probe_root.cpp','src/mtk_su.cpp','src/utils.cpp','src/log.cpp',
       '-llog','-static-libstdc++','-Wl,-Bstatic','-lc++','-Wl,-Bdynamic')
& $cc @a

# rootcmd (提权后执行命令)
$a = @('-std=c++20','-O2','-Iinclude','-o','rootcmd',
       'src/root_cmd.cpp','src/mtk_su.cpp','src/utils.cpp','src/log.cpp',
       '-llog','-static-libstdc++','-Wl,-Bstatic','-lc++','-Wl,-Bdynamic')
& $cc @a

# tr (cmdq 健康检查)
$a = @('-std=c++20','-O2','-Iinclude','-o','tr',
       'src/test_read.cpp','src/mtk_su.cpp','src/utils.cpp','src/log.cpp',
       '-llog','-static-libstdc++','-Wl,-Bstatic','-lc++','-Wl,-Bdynamic')
& $cc @a
```

> **PowerShell 坑**：必须用 `@(...)` 数组传参。直接写 `-Wl,-Bstatic` 会被
> PowerShell 的逗号解析搞坏。

> **必须加 `-static-libstdc++ -Wl,-Bstatic -lc++ -Wl,-Bdynamic`**，
> 否则设备上报 `library "libc++_shared.so" not found`。

### 6.3 编译产物验证

源码编译出来的 `proot` 应该和 `bin/proot` 的 SHA256 一致：
```
5B025FF0A7ACC80125860357...
```
不一致说明源码被改动过。

---

## 7. 技术原理（简述）

```
┌─────────────────────────────────────────────────────┐
│ 1. open("/proc/mtk_cmdq", O_RDONLY)                 │
│    这个 proc 节点权限是 -rw-r--r--，shell 可读        │
├─────────────────────────────────────────────────────┤
│ 2. ioctl(ALLOC_WRITE_ADDRESS) 分配 DMA 缓冲区        │
│    返回 startPA (物理地址)                           │
├─────────────────────────────────────────────────────┤
│ 3. ioctl(EXEC_COMMAND) 让 cmdq DMA 控制器执行指令:   │
│    - MOVE  物理地址 -> CMDQ_DATA_REG_DEBUG_DST       │
│    - READ  该地址内容 -> CMDQ_DATA_REG_DEBUG         │
│    - MOVE  DMA缓冲区地址 -> CMDQ_DATA_REG_DEBUG_DST  │
│    - WRITE CMDQ_DATA_REG_DEBUG -> DMA缓冲区          │
│    写路径把 READ/WRITE 对调即可                      │
├─────────────────────────────────────────────────────┤
│ 4. 于是获得任意物理内存读写能力                       │
├─────────────────────────────────────────────────────┤
│ 5. 定位自身 task_struct:                             │
│    init_task.tasks -> 遍历链表 -> pid+comm 匹配      │
├─────────────────────────────────────────────────────┤
│ 6. task->cred (0x490) -> cred 结构                   │
│    把 uid/gid/suid/sgid/euid/egid/fsuid/fsgid 清零   │
│    + cap_* 全置 1                                    │
├─────────────────────────────────────────────────────┤
│ 7. getuid() == 0  ✅                                 │
└─────────────────────────────────────────────────────┘
```

---

## 8. 目录结构

```
release_vivo_y75_root/
├── README.md               ← 本文档（完整说明）
├── QUICKREF.md             ← 一页速查卡（打印出来看这个）
├── bin/
│   ├── proot               ← 提权工具（主要用这个）
│   ├── rootcmd             ← 提权后执行命令
│   └── tr                  ← cmdq 驱动健康检查
├── adb/                    ← 自带 adb，解压即用，无需另装
│   ├── adb.exe
│   ├── AdbWinApi.dll
│   └── AdbWinUsbApi.dll
├── src/
│   ├── probe_root.cpp      ← proot 源码
│   ├── root_cmd.cpp        ← rootcmd 源码
│   ├── test_read.cpp       ← tr 源码
│   ├── mtk_su.cpp          ← cmdq 读写原语
│   ├── utils.cpp           ← 指针/地址工具
│   ├── log.cpp             ← 日志
│   └── (kallsyms/task/selinux/disasm/main — 上游 mtk-su 组件)
├── include/                ← 对应头文件
└── scripts/
    └── root.bat            ← Windows 一键脚本
```

---

## 附录 A：为什么不能用 mtk-su 原版

原版 `mtk-su`（diplomatic@XDA，r20）在这台机器上**读得出内核内存但拿不到 root**，
原因是它假设 32 位 ARM：

| 位置 | 原版值 | 本机应为 |
|---|---|---|
| `PAGE_OFFSET` | `0xc0000000` | `0xffffff8008080000` |
| `PHYS_OFFSET` | `0x40000000` | `0x40080000` |
| `get_kern_ptr_size()` | `4` | `8` |
| `is_kernel_address()` 范围 | `0xc0000000~0xd0000000` | `0xffffff80...` 起 |
| ioctl 命令号 | `_IOW` 宏 | 硬编码 `0x41107803` |
| cred 偏移假设 | `comm - 8` | 实测 `0x490` |

本项目把这些全改了，所以能工作。

## 附录 B：只想改 PvZ2 存档（不需要 root）

植物大战僵尸 2 的存档不需要 root：

```bash
# 1. 找到包名
adb shell pm list packages | grep -i "popcap\|pvz\|beijing"

# 2. 拉存档
adb pull /sdcard/Android/data/<包名>/files/No_Backup/pp.dat

# 3. 用在线工具或 SMR ToolBox 改
#    SMR ToolBox 包名: com.smr.toolbox

# 4. 推回去
adb push pp.dat /sdcard/Android/data/<包名>/files/No_Backup/
```

如果是**内存修改**（GameGuardian 那种实时改金币），那个才需要 root。

## 附录 C：走向持久 root

需要 Magisk + 刷 boot.img。障碍：

1. `boot_orig.img`（12.1 MB）已在手，能离线打 Magisk 补丁
2. 但刷入需要 **BROM 模式或 fastboot**
3. vivo 把 BROM USB 关了 —— `0e8d:0003` 从未出现过，只有 `0e8d:2000`
   闪现 6.4 秒（preloader 模式，不足以进入 BROM 协议）
4. fastboot 也没开（`adb reboot bootloader` 无效）

**替代思路**：用本包拿到的临时 root 直接写 `/system`。
但 `system` 分区有 dm-verity 保护，需要先 `adb disable-verity` 再 remount，
且改完开机校验可能失败。风险较高，未在本项目验证。
