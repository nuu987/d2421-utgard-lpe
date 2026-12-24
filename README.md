# d2421-utgard-lpe

Local privilege escalation and persistent `su` for the **Anker Nebula Capsule II**
(model **D2421 / DM8261**): Amlogic S905X, Android 9 arm32, Mali-450 Utgard r8p0 vermagic=4.9.y SMP preempt mod_unload modversions ARMv7,
Linux 4.9.113-gbaf7210-dirty  

> Notice: Must strictly matc the kernel and GPU build version string, otherwise, technically, it won't work. call ai agent to do that work.  

It runs from `adb shell` (uid 2000, `u:r:shell:s0`) to
`uid=0` and installs a root daemon with a standard `su` front end.
No AVB/dm-verity-verified partition is written; a reboot restores everything.

## How it works (short)

1. **GPU arbitrary physical write.** `mali_mem_validation_check()` is compiled
   out in Amlogic's Utgard driver (`#if 0`), so `MALI_IOC_MEM_BIND` with the
   external backend accepts any physical address. The Utgard PP write-back unit
   then writes 64 bytes per job to any physical page. This firmware is ARM32,
   so no aarch64 helpers are needed.
2. **`sys_call_table` window.** One GPU write fills `sys_call_table[299..314]`
   (16 unused slots) with a single kernel address. The kernel immediately
   dispatches syscall 299 into it. The target address is fixed for this
   firmware build; there is no runtime probing.
3. **Bootstrap.** `prepare_creds` → patch the returned `cred` (uid/gid 0, all
   capabilities) with a `memset` call → `commit_creds`. The session keyring is
   preserved, so FBE `/data` remains writable. The table is restored to
   `sys_ni_syscall` before returning.
4. **Root daemon.** The elevated process forks a detached daemon
   listening on the abstract unix socket `amlutgard_su_v1`. A non-setuid
   client connects to it (`/data` is `nosuid`).
5. **`su` on `$PATH`.** The client is bind-mounted over `/sbin`, the first entry
   of `$PATH`. The bind is in-memory only; the backing blocks are untouched and
   a reboot removes it.

## Usage

```powershell
adb push amlutgard_su /data/local/tmp/amlutgard_su
adb shell chmod 755 /data/local/tmp/amlutgard_su
adb shell /data/local/tmp/amlutgard_su -d     # deploy once per boot

adb shell su -c id                            # uid=0(root)
adb shell su -c 'mount | head'                # any command
adb shell -t su                               # interactive root shell
```

Options for `amlutgard_su`:

| Option | Effect |
|---|---|
| (none) | deploy, then enter a root shell |
| `-c <cmd>` | deploy, then run `<cmd>` |
| `-d`, `--daemon` | deploy and exit |
| `-s`, `--stop` | stop the daemon and restore `/sbin` |
| `-i`, `--status` | check whether the daemon is reachable |
| `--dry-run` | calibrate the GPU write path only; nothing is written |
| `-h`, `--help` | usage |

The `su` client accepts `-c CMD`, `0 CMD`, `root CMD`, `--`, `-v` / `--version`,
`-h` / `--help`. With a TTY it opens an interactive PTY shell; without one
(`Runtime.exec`, a pipe, a redirection) it feeds stdin to `sh` as a script, so
`echo id | su` and `su <<EOF ... EOF` behave as expected.

## Build

```sh
arm-linux-musleabihf-gcc -O2 -static -no-pie -s -o amlutgard_su amlutgard_su.c
```

`-O0` does not compile (inline-asm constraint); use `-O1` or higher.

## Known issues and scope

- **`/proc` remount breaks the system.** The root shell runs in the global
  mount namespace, and procfs/sysfs share one superblock. If a root app runs
  `mount -o remount,ro /proc` (a file manager started from `/` was seen doing
  this), zygote can no longer set app SELinux contexts and every launched app
  aborts until reboot. This version does not guard against it.
- **SELinux stays Permissive** for the rest of the boot. Any app can call `su`;
  there is no per-uid approval prompt.
- **Root-only, single-user design.** `su 1000 CMD` still runs as root; there is
  no uid switching.
- **Addresses are build-specific.** A different kernel build will likely panic
  (`panic_on_oops` is cleared during the chain, but wrong writes can still
  crash). Re-derive the addresses offline first.
- **Side effect:** in the booted session `keyctl` / `add_key` / `request_key`
  (slots 309–311) become `sys_ni_syscall`. fscrypt's internal `request_key` is
  unaffected and `/data` works.
- **Temp root.** `/data/local/tmp/amlutgard_su` and `.su_sbin/su` remain on
  disk but are inert without the daemon.

## LICENSE

MIT