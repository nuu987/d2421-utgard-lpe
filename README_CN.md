# d2421-utgard-lpe

针对 **Anker Nebula Capsule II**（型号 **D2421 / DM8261**）的临时 root 并安装常驻 `su` daemon  
设备信息：Amlogic S905X, Android 9 arm32, Mali-450 Utgard r8p0 vermagic=4.9.y SMP preempt mod_unload modversions ARMv7,
Linux 4.9.113-gbaf7210-dirty  

> 注意：必须严格匹配此系统版本，否则一般无法使用，建议让AI帮你适配  

从 `adb shell`（uid 2000，`u:r:shell:s0`）出发提权到 `uid=0`，
并安装一个带标准 `su` 前端的 root 守护进程。

## 原理

1. **GPU 任意物理写。** Amlogic 的 Utgard 驱动里 `mali_mem_validation_check()`
   被编译掉了（`#if 0`），因此带 external 后端的 `MALI_IOC_MEM_BIND`
   接受任意物理地址。Utgard PP 的写回单元随后每个 job 向任意物理页写入 64 字节。
   本固件是 ARM32，所以不需要 aarch64 辅助程序。
2. **`sys_call_table` 窗口。** 一次 GPU 写入把 `sys_call_table[299..314]`
   （16 个未使用的槽位）全部填成同一个内核地址，内核随即把系统调用 299 派发过去。
   目标地址对该固件版本是固定的，不做运行时探测。
3. **引导** 用 `prepare_creds` 拿到 `cred` 副本，借 `memset` 把 uid/gid 改为 0、
   打开全部 capability，再 `commit_creds`。session keyring 被保留，因此 FBE 的
   `/data` 仍可写。返回前把系统调用表恢复为 `sys_ni_syscall`。
4. **root 守护进程。** 提权后的进程 fork 出一个脱离终端的守护进程，监听抽象
   unix socket `amlutgard_su_v1`。客户端不是 setuid（`/data` 挂载为 `nosuid`），
   只是连接该 socket。
5. **安装 `su` 至 `$PATH`。** 客户端通过 bind mount 挂到 `/sbin`（`$PATH` 的第一项）。
   bind 只在内存中生效，底层块设备一个字节未改，重启即消失。

## 用法

```bash
adb push amlutgard_su /data/local/tmp/amlutgard_su
adb shell chmod 755 /data/local/tmp/amlutgard_su
adb shell /data/local/tmp/amlutgard_su -d     # 开机运行一次

adb shell su -c id                            # uid=0(root)
adb shell su -c 'mount | head'                # 任意命令
adb shell -t su                               # 交互式 root shell
```  

<br>

`amlutgard_su` 参数：

| 参数 | 作用 |
|---|---|
| （无） | 部署，然后进入 root shell |
| `-c <cmd>` | 部署，然后执行 `<cmd>` |
| `-d`, `--daemon` | 部署后退出 |
| `-s`, `--stop` | 停止守护进程并恢复 `/sbin` |
| `-i`, `--status` | 检查守护进程是否可达 |
| `--dry-run` | 只校准 GPU 写入路径，不写内核 |
| `-h`, `--help` | 用法 |

`su` 客户端接受 `-c CMD`、`0 CMD`、`root CMD`、`--`、`-v` / `--version`、
`-h` / `--help`。有 TTY 时打开交互式 PTY shell；没有 TTY 时把 stdin 当作脚本喂给 `sh`，所以
`echo id | su` 和 `su <<EOF ... EOF` 都符合预期。

## 构建

```bash
arm-linux-musleabihf-gcc -O2 -static -no-pie -s -o amlutgard_su amlutgard_su.c
```

`-O0` 无法编译（内联汇编约束），请用 `-O1` 或更高。

## 已知问题与适用范围

- **`/proc` 被 remount 会导致整机停摆。** root shell 运行在全局 mount namespace 中，
  而 procfs/sysfs 共用一个 superblock。如果 root 应用执行
  `mount -o remount,ro /proc`（曾观察到文件管理器从 `/` 启动时这样做），
  zygote 将无法设置应用的 SELinux 上下文，此后每个新启动的应用都会 abort，直到重启。
  本版本对此没有防护。
- **SELinux 在本次开机内保持 Permissive。** 任何应用都可以调用 `su`，
  没有按 uid 的授权弹窗。
- **仅 root、单用户设计。** `su 1000 CMD` 仍以 root 执行；不做 uid 切换。
- **地址依赖具体固件版本。** 换一个内核版本很可能 panic
  （提权链中会清除 `panic_on_oops`，但错误的写入仍可能崩溃）。请先离线推导地址。
- **副作用：** 本次开机内 `keyctl` / `add_key` / `request_key`（槽位 309–311）
  变成 `sys_ni_syscall`。fscrypt 内部的 `request_key` 不受影响，`/data` 正常。
- **临时 root。** `/data/local/tmp/amlutgard_su` 和 `.su_sbin/su` 会留在磁盘上，
  但没有守护进程时它们是无害的。

## LICENSE

MIT
