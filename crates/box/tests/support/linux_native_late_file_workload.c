/* A static native 64-bit workload that reads names the host creates after the box started. */
#include <asm/unistd.h>
#include <fcntl.h>

static long invoke(long n, long a, long b, long c, long d) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
#elif defined(__x86_64__) && !defined(__ILP32__)
    register long r10 __asm__("r10") = d;
    __asm__ volatile("syscall" : "+a"(n) : "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory", "cc");
    return n;
#else
#error "native workloads require ARM64 or native x86-64"
#endif
}

static const char *workspace;

static long length(const char *text) {
    long count = 0;
    while (text[count]) count++;
    return count;
}

static void say(const char *text) { invoke(__NR_write, 1, (long)text, length(text), 0); }

static void say_number(long value) {
    char digits[24];
    int at = 23;
    digits[at] = 0;
    if (value < 0) value = -value;
    do { digits[--at] = '0' + value % 10; value /= 10; } while (value);
    say(digits + at);
}

static long open_name(const char *name) {
    char path[512];
    long at = 0;
    for (long i = 0; workspace[i] && at < 400; i++) path[at++] = workspace[i];
    path[at++] = '/';
    for (long i = 0; name[i] && at < 500; i++) path[at++] = name[i];
    path[at] = 0;
    return invoke(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
}

/* Prints "<stage> <name> OK:<first line>" or "<stage> <name> ERR:<errno>". */
static void read_name(const char *stage, const char *name) {
    long fd = open_name(name);
    say(stage); say(" "); say(name);
    if (fd < 0) { say(" ERR:"); say_number(fd); say("\n"); return; }
    char bytes[64];
    long count = invoke(__NR_read, fd, (long)bytes, sizeof(bytes) - 1, 0);
    invoke(__NR_close, fd, 0, 0, 0);
    if (count < 0) { say(" READERR:"); say_number(count); say("\n"); return; }
    while (count > 0 && bytes[count - 1] == '\n') count--;
    bytes[count] = 0;
    say(" OK:"); say(bytes); say("\n");
}

/* Waits up to 30 seconds for the host to create the marker file `name`. */
static int wait_for(const char *name) {
    for (int i = 0; i < 600; i++) {
        long fd = open_name(name);
        if (fd >= 0) { invoke(__NR_close, fd, 0, 0, 0); return 1; }
        long pause[2] = {0, 50000000};
        invoke(__NR_nanosleep, (long)pause, 0, 0, 0);
    }
    return 0;
}

void late_main(long *stack) {
    workspace = ((char **)(stack + 1))[1];
    read_name("early", ".env");
    say("READY\n");
    if (!wait_for("go1")) { say("TIMEOUT go1\n"); invoke(__NR_exit, 3, 0, 0, 0); }
    read_name("created", ".env");
    read_name("created", "allowed.txt");
    say("STAGE1_DONE\n");
    if (!wait_for("go2")) { say("TIMEOUT go2\n"); invoke(__NR_exit, 3, 0, 0, 0); }
    read_name("renamed", ".env.local");
    read_name("replaced", ".env");
    say("DONE\n");
    invoke(__NR_exit, 0, 0, 0, 0);
    __builtin_unreachable();
}

#if defined(__aarch64__)
__asm__(".global _start\n_start:\nmov x0, sp\nbl late_main\n");
#elif defined(__x86_64__) && !defined(__ILP32__)
__asm__(".global _start\n_start:\nmov %rsp, %rdi\nandq $-16, %rsp\ncall late_main\nud2\n");
#endif
