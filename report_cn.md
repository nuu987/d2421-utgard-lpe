# amlutgard_su_v1 — 项目复盘报告

**日期**：2026-12-07
**状态**：实机验证通过
**产物**：`amlutgard_su`（静态 ARM32 musl，79,108 B）

| 项 | 值 |
|---|---|
| 二进制 | `amlutgard_su`，79,108 B |
| sha256 | `4303bbfa0f6ceddbc3d8dd656c658066b6260eb7811bdf32c4bfdc98a03f831f` |
| 源码 | `amlutgard_su.c`，2162 行 / 76,975 B |
| 源码 sha256 | `79e9f252082c68f5...`（见 README） |
| 编译 | `arm-linux-musleabihf-gcc -O2 -static -no-pie -s -o amlutgard_su amlutgard_su.c` |

---

## 一、需求回顾

最初的工具只能在 `amlutgard_su` 进程里获得 root：

```sh
amlutgard_su          # 进入一个 root shell
amlutgard_su -c id    # 跑一条命令
```

这不满足"标准 root 获取方式"：

1. 不能像 `su` 那样在任意 shell 里随时切换
2. 普通应用无法通过标准接口取得 root
3. 每次需要 root 都要重新运行工具

**目标**：在不触碰任何 AVB 校验分区的前提下，让 `su` 在本次开机内可用，
重启后失效但只需重新运行一次工具即可恢复。

---

## 二、关键约束与破局思路

### 2.1 约束一：`/data` 是 `nosuid`

```
/dev/block/data on /data type ext4 (rw,seclabel,nosuid,nodev,...)
```

**传统 su 是 setuid-root 二进制，在 nosuid 挂载上完全失效。**

**破局**：不用 setuid。提权后的进程 fork 出一个常驻守护进程（它已持有 uid 0），
`su` 只是一个普通可执行文件，通过 socket 请求守护进程代为执行。

### 2.2 约束二：`su` 必须在 `$PATH` 里

默认 `$PATH`：

```
/sbin:/system/sbin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
```

这些目录**全部位于只读分区**（rootfs / dm-verity），不能写入。

**破局**：`mount --bind`。

### 2.3 为什么 `mount --bind` 不触碰 AVB

| 操作 | 是否写块设备 | AVB 影响 |
|---|---|---|
| `mount -o remount,rw /system` + 写文件 | 是 | ❌ 破坏 verity |
| **`mount --bind /data/x /sbin`** | **否** | ✅ **无影响** |

`mount --bind` 只在内核 mount 表里插入一条重定向，
底层块设备一字节不变。dm-verity 校验的是块内容，因此不受影响；重启后挂载消失。

**实测验证**：部署并重启后

```
ro.boot.verifiedbootstate = green
ro.boot.veritymode        = enforcing
ro.boot.vbmeta.device_state = locked
ro.boot.vbmeta.digest     = e34b7a4f...（与出厂一致）
```

`green` + `locked` + `enforcing` 三项同时成立，**证明完整 AVB 链通过**。

### 2.4 约束三：`mount --bind` 的可见性

实测三个关键进程的 mount namespace：

| 进程 | mount ns |
|---|---|
| init | `mnt:[4026531840]` |
| adb shell | `mnt:[4026531840]` |
| systemui | `mnt:[4026531840]` |

**全系统共享同一个 mount namespace**，且 `/` 是 `shared:1`。
所以 bind mount 一执行，**所有进程（含普通 app）立即可见**。

---

## 三、最终架构

```
amlutgard_su（运行一次）
  └─ stage1..5 提权到 uid=0（保留 FBE session keyring）
      ├─ fork 出脱离终端的守护进程 → 监听 abstract unix socket
      │    socket 名: amlutgard_su_v1（不落盘）
      └─ 把自身复制为 /data/local/tmp/.su_sbin/su
           └─ mount --bind /data/local/tmp/.su_sbin /sbin
                └─ /sbin/su 出现在 $PATH 首位

之后任意 shell：
  su -c "id"          → 客户端连 socket → 守护进程以 root 执行 → 回传输出与退出码
  su                  → 交互式 root shell（PTY）
  su 0 cmd / su root cmd / su -- cmd   → 兼容写法
```

### 3.1 为什么 staging 放 `/data/local/tmp`

| 目录 | SELinux 标签 | 策略中的 execute 允许 |
|---|---|---|
| `/data/local/sbin` | `system_data_file` | **无** |
| `/data/local/tmp` | `shell_data_file` | **有**（`allow shell shell_data_file (file (... execute ...))`）|

实测在 Enforcing 下：

```
$ /data/local/sbin/su
sh: /data/local/sbin/su: can't execute: Permission denied
```

所以 staging 必须放在 `shell_data_file` 目录下 —— 即使将来 SELinux 恢复 Enforcing 也能执行。

### 3.2 通信协议

```
客户端 → 守护进程
  [4 字节小端 cmdlen][cmdlen 字节命令]
  cmdlen == 0          → 交互式 PTY 会话
  cmdlen == 0xFFFFFFFF → 请求守护进程退出

守护进程 → 客户端
  [1 字节 type][4 字节小端 len][len 字节数据]
    type 1 = 输出数据（stdout/stderr 合并）
    type 2 = 退出状态（4 字节）
```

二进制安全，可承载 `dd` 之类的任意输出。

---

## 四、开发过程中发现并修复的问题

### 4.1 交互式 su 命令重复回显

**现象**

```
DM8261:/ # whoami
whoami          ← 多出来的这一行
root
```

**成因**：两个终端都在回显。

- 外层终端（adb shell）回显用户键入的字节
- 守护进程侧的 PTY 也回显一次

**修复**：客户端在转发期间把外层 stdin 设为 **raw 模式**
（`su_raw_stdin()`，关闭 `ECHO|ICANON|ISIG|IEXTEN`、关 `OPOST`），
让**守护进程侧 PTY 成为唯一回显源**。这与 `ssh` / `su -` 的做法一致。

退出时用 `tcsetattr` 恢复原终端设置。

### 4.2 `su -c` 在交互式 `su` 里永久卡住

**现象**：在 `su` 打开的 shell 里执行 `su -c whoami`，命令永不返回；
退出交互式 su 后才立刻完成。

**成因**：守护进程的 accept 循环是**串行**的

```c
for (;;) {
    int cfd = accept(lfd, 0, 0);
    int stop = su_serve_one(cfd);   /* 阻塞到该连接结束 */
    if (stop) _exit(0);
}
```

这个设计是为了把 `--su-stop` 的返回值传回循环，但导致
**同一时刻只能服务一个客户端**。交互式 su 是长连接，第二条连接永远排不到。

**修复**：改为 fork-per-connection

```c
pid_t w = fork();
if (w == 0) { close(lfd); su_serve_one(cfd); _exit(0); }
close(cfd);
while (waitpid(-1, 0, WNOHANG) > 0) ;   /* 非阻塞回收 */
```

`--su-stop` 改为子进程 `kill(getppid(), SIGTERM)`，监听进程在 SIGTERM handler
里置标志，accept 被 EINTR 打断后退出。`fork()` 失败时退回就地处理。

### 4.3 未使用的死参数

| 项目 | 依据 |
|---|---|
| `calib_try()` 的 `first_out` / `slot0_eq_out` | 调用方收到后从不读取 |
| `calib_try()` 的 `fm` / `enc` | 唯一调用点传常量 |
| `calibrate()` 的 `width_out` | `width` 只写不读 |
| `selftest_offset()` 的 `enc` | 唯一调用点传 0 |
| `stage4_commit_cred()` 返回值 | 调用方从不检查，改为 `void` |

同时把 `fmt` / `enc` 从参数链下沉为 `WB_FMT` / `ENC_ID` 常量（硬件常量）。

### 4.4 命名遗留

最初工具叫 `poc`。已全项目重命名为 `amlutgard_su`：

- 源码内所有引用（注释、提示、临时文件名）
- 二进制名
- 源码文件名
- README

二进制中已无任何 `poc` 字样（`strings` 验证为 0）。

### 4.5 一处误判（记录以警后者）

排查中曾把 `fmt`（GPU 写回格式）列为"死参数"，与 `width` 并列。
**这是错误的**。`fmt = 0x08` 最终被写进 GPU 任务描述符的 `job+176`，
是真实硬件参数；而 `width` 只是没人读的局部变量。

> 教训：判断参数是否死亡必须追到最终使用者。

---

## 四之二、参数处理的完整审计（2026-12-07）

### 起因

发现 `su --su-stop` 静默无输出，且在交互式 shell 下会短暂影响终端状态。
追查后发现这不是单点 bug，而是参数层存在系统性的宽松处理。

### 用模拟器枚举全部边界

把 `su_parse` 的逻辑用 Python 复刻，对 31 种 argv 组合逐条求值。修复前的结果里
有 **7 处异常**：

| argv | 修复前行为 | 问题 |
|---|---|---|
| `su -c` | 静默开一个交互式 shell | 缺操作数却不报错 |
| `su -c ''` | 命令长度为 0 → 被当成"开 shell" | **空命令与交互式标记冲突** |
| `su ''` | 命令长度为 0 → 开 shell | 同上 |
| `su --` | 静默开 shell | 可接受（`--` 后无内容） |
| `su 0` / `su root` / `su -l` | 静默开 shell | 可接受（只给了用户/选项） |
| `su --su-stop` | **选项被吞，转成交互式** | 严重：既无报错又留下搁浅会话 |

### 根本原因：空命令与协议标记撞车

通信协议里 `cmdlen == 0` 表示"请给我一个交互式 shell"。而
`su -c ''` 拼出的命令长度也是 0 —— 两者在协议层无法区分。

**因此空命令必须在客户端就被拒绝**，不能发出去。

### 修复

1. **严格选项解析**
   只忽略已知的兼容选项（`-l -p -s -m --login --preserve-environment --shell
   --mount-master`）。其余以 `-` 开头的参数一律报错，不再静默跳过。

2. **区分三类失败**
   ```c
   *bad_opt:  0 = 正常
             >0 = 未知选项的下标
             -1 = "-c" 后缺少操作数
             -2 = 命令文本为空
   ```
   对应三条不同的错误信息，不再混用。

3. **拒绝空命令**
   拼接后的命令若长度为 0，直接报错。这堵住了"空命令变成交互式 shell"的通道。

4. **`main` 侧同步加固**
   - `argv[1]` 是空字符串 → 报 `[-] empty option`
   - `-c ""` → 报 `[-] -c needs a non-empty command`
   - 部署完成后额外再校验一次 `argv[cmd_idx]` 非空

### 修复后

31 个用例全部符合预期：

```
su                      -> 交互式
su -c id                -> 执行 id
su -c                   -> 报错 "-c requires a command"
su -c ''                -> 报错 "command is empty"
su ''                   -> 报错 "command is empty"
su --su-stop            -> 报错 "unknown option: --su-stop"
su 0 -c                 -> 报错 "-c requires a command"
su -l id                -> 执行 id（兼容）
su -- id                -> 执行 id
```

### 顺带修正的一处分析错误

先前把用户日志里的

```
DM8261:/ # /da          ^C
130|DM8261:/ # /data/
```

解读为"按 Ctrl-C 之后补全才恢复"。**这是错的**：`/da` + TAB 补全成 `/data/`
本身就证明补全当时已经正常，后面的 `/data/^C` 只是多余输入。
真正的终端异常只体现在 `^C` 被当作字面字符回显，且持续很短。

---

## 四之三、深层边界审计（第二轮，2026-12-07）

参数层修好之后，又对**协议层、资源生命周期、并发、信号**做了一轮审计。
这一轮的问题更难发现，多数是"看起来正常、实际静默出错"。

### D1 超长命令被静默丢弃（实测确认）

```
$ su -c "$(cat bigcmd.sh)" ; echo rc=$?     # 70005 字节
rc=0                                          ← 报成功
（没有任何输出）                                ← 但命令没执行
```

服务端 `if (clen > 65536) { close(cfd); return; }` 直接断开，
客户端的 `read_full` 拿到 EOF → `break` → `rc` 仍是初始值 0。

**修复**：服务端回一帧错误文本 + 退出码 126；客户端把 `rc` 的初值改为 **1**
（"没收到 FR_EXIT 就不算成功"）。

验证：
```
su: command too long (max 65536 bytes)
rc=126
```

### D2 重复部署报"失败"（实测确认）

```
$ amlutgard_su --su        # 服务已在运行
[!] could not stage su under /sbin; no su available this boot   ← 谎报
[+] root service started                                        ← 也谎报
```

而实际 `/sbin` 完好、`su` 可用。

**成因**：`su_mount_over_sbin()` 开头 `umount("/sbin")` 返回 **EBUSY**
（有进程正从 `/sbin/su` 执行），随后 `mount()` 也失败。

**修复**：
- umount 失败不再视为致命
- `sbin_is_our_mount()` 用 `st_dev`/`st_ino` 判断 `/sbin/su` 是否已经
  就是 staging 里那个文件；是则直接视为成功

### D3 守护进程绑定失败仍打印"started"

`su_daemonize()` 的父进程在 fork 后立刻 `return 0`，此时子进程的 `bind()`
还没执行，所以 bind 失败也会打印成功。

**修复**：加一条 ack 管道。守护进程在 `bind`+`listen` 成功后写 `'K'`，
`socket` 已存在（EADDRINUSE）写 `'E'`，其它失败写 `'F'`。父进程据此分别输出：

```
[+] root service started (abstract socket amlutgard_su_v1)
[=] root service already running; kept the existing one
[!] could not start root service
```

**这次修复自己引入过一个回归**：父进程用阻塞 `read()` 等 ack，而管道写端被
孙进程继承，导致 `--su` 每次部署都挂起 3 秒以上甚至永久阻塞。
改为 `poll()` + 3 秒超时后解决。

### D4 fork 失败时在父进程里处理连接

```c
if (w < 0) { su_serve_one(cfd); continue; }
```

fork 失败通常意味着资源耗尽，此时让监听进程去处理一个可能长期存在的连接，
会让服务彻底停摆。

**修复**：直接 `close(cfd)` 并继续，客户端看到 EOF 后报失败。

### D5 `--su-stop` 的 umount 静默失败

旧实现由**客户端**执行 `umount("/sbin")`，而 `--su-stop` 分支在 `do_exploit()`
之前，进程还是 **uid 2000**，没有 `CAP_SYS_ADMIN`，必然 EPERM。
而且失败只是打印一行，用户很容易忽略。

**修复**：改由**守护进程**（始终持有 uid 0）在退出前 umount，
并通过 ack 帧把结果回传。客户端不再需要任何特权。

### D6 `su_copy_one()` 可能把自己截断

```c
int in  = open(self, O_RDONLY);
int out = open(dst, O_WRONLY|O_CREAT|O_TRUNC, 0755);
```

若 `self == dst`（直接从 staging 目录运行时 `argv[0]` 就是它），
`O_TRUNC` 会先把源文件清空。

**修复**：先 `stat` 比较 `st_dev`/`st_ino`，同一 inode 则直接返回 0。

### D10 僵尸进程累积

```c
while (waitpid(-1, 0, WNOHANG) > 0) ;   // 只在 accept() 之后执行
```

如果连接间有空隙，退出的子进程会以僵尸状态停留，直到**下一个客户端**到来。
实测观察到 `Z` 状态进程。

**修复**：安装 `SIGCHLD` 处理器（`SA_RESTART|SA_NOCLDSTOP`）立即回收。
连接子进程在 `fork` 之后把 `SIGCHLD` 重置为 `SIG_DFL`，
避免抢走 `su_run_command()` / `su_run_pty()` 自己的 `waitpid`。

### D11 `--su-stop` 不能真正终止守护进程（最隐蔽）

**现象**：`--su-stop` 打印 `stopped`，但守护进程仍在、socket 未释放。

**根因**：`signal(SIGTERM, su_on_term)` 安装的处理器带 **`SA_RESTART`**。
于是 `accept()` 被内核自动重启，**不返回 EINTR**，
`su_stop_requested` 标志永远没机会被检查——除非恰好有下一个客户端连进来。

**修复**：改用 `sigaction`，`sa_flags = 0`（不带 `SA_RESTART`），
让 `accept()` 返回 `EINTR`。

验证：
```
root service: stopped (/sbin restored)
proc  : none
socket: 0
sbin  : charger  ueventd  watchdogd
```

### D12 `/sbin` 挂载状态误判（实测确认）

**现象**：在从未部署过的干净系统上执行 `--su-stop`：

```
root service: already DOWN
note: /sbin may still be bind-mounted. Likely holders:
      (no visible process; a root-owned one may be hidden)
```

而紧接着 `ls /sbin` 显示 `charger ueventd watchdogd` —— 根本没有挂载。

**成因**：判断方式错了。

```c
if (umount("/sbin") == 0) { ... }
else { printf("/sbin may still be bind-mounted ..."); }
```

`--su-stop` 在 `do_exploit()` 之前执行，进程是 **uid 2000**。
非特权进程调用 `umount` **无论目标是否挂载都返回 EPERM**，
于是"没有权限"被误读成"仍在挂载"。

**修复**：直接读 `/proc/self/mountinfo`（世界可读，不依赖权限），
按第 5 个字段精确匹配挂载点：

```c
static int sbin_is_mounted(void);   /* 1=挂载中, 0=未挂载, -1=无法判断 */
```

三态返回，杜绝猜测：

| 返回值 | 输出 |
|---|---|
| 1 | `note: /sbin is still bind-mounted. Likely holders:` + PID 列表 |
| 0 | `note: /sbin is clean (not a mount point)` |
| -1 | `note: could not read /proc/self/mountinfo; state unknown` |

**验证**（干净状态）：

```
root service: already DOWN
note: /sbin is clean (not a mount point)
```

### D7（未修，已记录）

多个交互式 `su` 并发时，都会把同一个 adb shell PTY 设为 raw，
先退出者恢复 termios 会覆盖后者。实际使用中很少并发交互式 su，影响轻微。

---

## 四之三、第三次审计：MiXplorer 导致整机卡死（2026-12-07）

### D14 非 TTY 也开 PTY（实测确认）

**现象**：MiXplorer 启用 root 后访问 `/`，界面永久卡住；每次重试泄漏一个 `sh`。

**成因**：`su_client_interactive()` 无论 stdin 是不是终端，都发送 `cmdlen=0`，
守护进程据此开 PTY 跑 `sh -i`。PTY 上的 `sh -i` **永远不会看到 EOF**
（终端不产生 EOF），于是它空转等待，而调用方（`Runtime.exec`）在
`read()` 上等输出直到超时。

同时在服务端留下孤儿：

```
4927     1 S     amlutgard_su      ← 守护进程
 5168  4927 S     amlutgard_su     ← 连接处理（卡住）
 5169  5168 Ss+   sh               ← 孤儿 shell，永久阻塞在 PTY
```

**修复**：按 TTY 分流，新增 `SU_OP_RAW` 协议值。

```c
int have_tty = isatty(0);
uint32_t clen = have_tty ? 0 : SU_OP_RAW;
```

`su_run_raw()` 用双管道 + **普通 `sh`（无 `-i`）**，行为等价于 `sh < file`，
stdin EOF 即退出表。PTY 会话另加固为杀整个进程组并阻塞回收。

**验证**：

| 场景 | 修复前 | 修复后 |
|---|---|---|
| `echo id \| su` | rc=1，无输出 | ✅ rc=0，`uid=0(root)` |
| `printf "id\nwhoami\n" \| su` | 卡住 | ✅ rc=0，两行结果 |
| `su < /dev/null` | rc=1 | ✅ rc=0，干净退出 |
| `su -c id` | ✅ | ✅ 不变 |

### D15 服务运行时客户端无法更新（实测确认，`ETXTBSY`）

**现象**：推送新二进制后重新 `-d`：

```
[!] could not stage su under /sbin; no su available this boot
```

但 `/sbin/su` 明明是旧版本。第二次测试因此**跑的还是旧客户端**，得出错误结论。

**成因**：`open(dst, O_WRONLY|O_CREAT|O_TRUNC)` 在目标正被执行时返回
`ETXTBSY`。守护进程的连接子进程正在执行 `/sbin/su`。

**修复**：写同目录临时文件再 `rename()`。`rename` 是原子的，不触碰旧 inode，
正在运行的进程继续用旧文件，新调用者用新文件。

**验证**：服务运行中直接重新部署，`/sbin/su` 与源文件 sha256 一致。

---

## 四之四、最终验证（2026-12-07）

| 项目 | 结果 |
|---|---|
| 部署耗时 | 0.2–0.3 s |
| `su -c whoami` | `root`，rc=0 |
| `su -c "echo a \| tr a b"` | `b`，rc=0 |
| `su 0 whoami` | `root` |
| `su -v` | `17.0:AMLUTGARD` |
| `su --su-stop` | `unknown option`，rc=1 |
| `su -c` | `-c requires a command`，rc=1 |
| `su -c ""` | `command is empty`，rc=1 |
| 超长命令 | `command too long`，**rc=126** |
| `su -c true` / `false` / `exit 42` | rc = 0 / 1 / 42（透传正确） |
| 不存在的命令 | `not found`，rc=127 |
| 重复部署 | `already running; kept the existing one`，功能不受影响 |
| `--su-stop` | 进程终止、socket 释放、`/sbin` 恢复 |
| 僵尸进程 | 无 |

---

## 五、SELinux 的取舍

### 5.1 现状

`stage1` 把 `selinux_enforcing` 写为 0，**且不恢复**。本次开机内全局 Permissive。

### 5.2 为什么保留 Permissive

提权后域仍是 `u:r:shell:s0`（`prepare_creds` 复制了 SELinux SID）。
从固件策略 `plat_sepolicy.cil` 实测 `shell` 域的权限：

| 目标 | shell 域权限 |
|---|---|
| `shell_data_file` | 完整读写执行 |
| `system_file` | 只读 + 执行 |
| **`dev_type` blk_file（原始分区）** | **仅 `getattr`** |
| **`labeledfs`（filesystem）** | **仅 `getattr`** |

**若恢复 Enforcing，`su` 将失去：**

- 读原始分区（`dd if=/dev/block/boot`）
- `mount` / `remount`

这会大幅削弱 root 的实际用途。因此选择保持 Permissive。

### 5.3 代价

本次开机内所有进程都不受 SELinux 约束，可能被某些应用检测到。
**完成敏感操作后建议重启**。

---

## 六、验证记录

| 项目 | 结果 |
|---|---|
| 部署后重启通过 AVB | ✅ `verifiedbootstate=green` |
| `su -c id` | ✅ `uid=0(root) gid=0(root)` |
| `su -c 'cmd \| grep x'` | ✅ 管道正常（走 `sh -c`） |
| `echo id \| su` | ✅ rc=0，非 TTY 正常执行 |
| `su < /dev/null` | ✅ rc=0，干净退出 |
| 交互式 `su` | ✅ 有提示符，命令只回显一次 |
| 交互式 su 里执行 `su -c` | ✅ 立即返回（修复 4.2 后） |
| `su 0 cmd` / `su root cmd` | ✅ |
| `amlutgard_su -i` | ✅ `root service: UP` |
| `amlutgard_su -s` | ✅ 停止并恢复 `/sbin` |
| 服务运行中重新部署 | ✅ `rename()` 原子替换（D15） |
| 重启后 | ✅ 服务消失，`/sbin` 复原 |
| `su -v` | ✅ `17.0:AMLUTGARD` |

---

## 七、已知边界

| 项 | 说明 |
|---|---|
| `keyctl` 在本次开机内失效 | slot 309/310/311 被覆盖为 `sys_ni`；fscrypt 走内核内部 `request_key()`，`/data` 正常 |
| SELinux Permissive | 见第五节 |
| 权限仅限本次开机 | 重启后 `su` 消失，需重新运行 `amlutgard_su -d` |
| `/sbin` 原有文件被遮蔽 | `charger`/`ueventd`/`watchdogd` 仅在开机早期/关机充电时使用，运行期无影响；`-s` 或重启恢复 |
| 并发无上限 | fork-per-connection 未限制连接数；单人设备风险低 |
| 应用兼容的现实边界 | `su -c` 可用；但需要授权弹窗、`--mount-master` 等 Magisk 专有行为不支持 |
| **`/proc` remount 可致整机停摆** | root shell 里 `mount -o remount,ro /proc` 会让 zygote 无法设置 app 上下文，此后任何 App 都起不来，只能重启。本版**不做防护**（见 v2） |

---

## 八、文件清单

| 文件 | 说明 |
|---|---|
| `amlutgard_su` | 静态 ARM32 musl 二进制（同时可作 `su` 使用） |
| `amlutgard_su.c` | 完整源码（2162 行） |
| `README.md` | 使用说明 |
| `report_cn.md` | 本文件 |
