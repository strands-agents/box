// POC: probe what a program in the agent VM can do on the boxfs mount. Usage: probe DIR
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char D[4096];
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void res(const char *what, int ok, const char *detail) {
  printf("%-4s  %-44s %s\n", ok ? "ok" : "FAIL", what, detail ? detail : "");
  fflush(stdout);
}
static const char *er(void) { static char b[64]; snprintf(b, sizeof b, "errno %d %s", errno, strerror(errno)); return b; }
static char *p(const char *name) { static char b[8][8192]; static int i; i = (i + 1) % 8; snprintf(b[i], sizeof b[i], "%s/%s", D, name); return b[i]; }
static int put(const char *path, const char *s) { int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd < 0) return -1; int n = write(fd, s, strlen(s)); close(fd); return n < 0 ? -1 : 0; }

int main(int argc, char **argv) {
  snprintf(D, sizeof D, "%s", argc > 1 ? argv[1] : "/home/box/work/probe");
  mkdir(D, 0755);
  char buf[256];
  int fd, fd2;

  // flock: two descriptors, the second must see the lock.
  put(p("lockf"), "x");
  fd = open(p("lockf"), O_RDWR); fd2 = open(p("lockf"), O_RDWR);
  if (fd < 0 || fd2 < 0) res("flock: open", 0, er());
  else {
    int a = flock(fd, LOCK_EX | LOCK_NB), ea = errno;
    int b = flock(fd2, LOCK_EX | LOCK_NB), eb = errno;
    snprintf(buf, sizeof buf, "first=%d(%s) second=%d(%s, want EWOULDBLOCK)", a, a ? strerror(ea) : "ok", b, b ? strerror(eb) : "ok");
    res("flock LOCK_EX, then a second LOCK_EX", a == 0 && b != 0 && eb == EWOULDBLOCK, buf);
    close(fd); close(fd2);
  }
  // fcntl (POSIX) locks: across processes.
  fd = open(p("lockf"), O_RDWR);
  struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
  int a = fcntl(fd, F_SETLK, &fl), ea = errno;
  pid_t c = fork();
  if (c == 0) { int f = open(p("lockf"), O_RDWR); struct flock g = {.l_type = F_WRLCK, .l_whence = SEEK_SET}; _exit(fcntl(f, F_SETLK, &g) == 0 ? 0 : (errno == EAGAIN || errno == EACCES) ? 1 : 2); }
  int st; waitpid(c, &st, 0);
  snprintf(buf, sizeof buf, "parent=%d(%s) child exit=%d (want 1: blocked)", a, a ? strerror(ea) : "ok", WEXITSTATUS(st));
  res("fcntl F_SETLK across processes", a == 0 && WEXITSTATUS(st) == 1, buf);
  close(fd);
  // O_EXCL lockfile, as git's index.lock.
  unlink(p("x.lock"));
  fd = open(p("x.lock"), O_WRONLY | O_CREAT | O_EXCL, 0644); int e1 = errno;
  fd2 = open(p("x.lock"), O_WRONLY | O_CREAT | O_EXCL, 0644); int e2 = errno;
  snprintf(buf, sizeof buf, "first=%s second=%s", fd >= 0 ? "ok" : strerror(e1), fd2 >= 0 ? "CREATED AGAIN" : strerror(e2));
  res("O_EXCL lockfile, twice", fd >= 0 && fd2 < 0 && e2 == EEXIST, buf);
  if (fd >= 0) close(fd);
  unlink(p("x.lock"));
  // mmap read.
  put(p("mm"), "hello mmap");
  fd = open(p("mm"), O_RDONLY);
  char *m = fd >= 0 ? mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
  res("mmap PROT_READ MAP_PRIVATE", m != MAP_FAILED && memcmp(m, "hello", 5) == 0, m == MAP_FAILED ? er() : "");
  if (m != MAP_FAILED) munmap(m, 4096);
  if (fd >= 0) close(fd);
  // mmap shared write, then read back with read().
  fd = open(p("mm"), O_RDWR);
  m = fd >= 0 ? mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
  if (m == MAP_FAILED) res("mmap MAP_SHARED write", 0, er());
  else {
    memcpy(m, "HELLO", 5); int s = msync(m, 4096, MS_SYNC), es = errno; munmap(m, 4096);
    char r[16] = {0}; pread(fd, r, 10, 0);
    snprintf(buf, sizeof buf, "msync=%d(%s) read back '%s'", s, s ? strerror(es) : "ok", r);
    res("mmap MAP_SHARED write + msync", s == 0 && memcmp(r, "HELLO", 5) == 0, buf);
  }
  if (fd >= 0) close(fd);
  // exec a script and an ELF from the mount.
  put(p("s.sh"), "#!/usr/bin/bash\necho script-ran\n"); chmod(p("s.sh"), 0755);
  snprintf(buf, sizeof buf, "%s/s.sh > %s/s.out 2>&1", D, D);
  int r1 = system(buf);
  res("exec a #! script from the mount", r1 == 0, r1 ? "nonzero" : "");
  snprintf(buf, sizeof buf, "/usr/bin/cp /usr/bin/true %s/true.bin && %s/true.bin", D, D);
  int r2 = system(buf);
  snprintf(buf, sizeof buf, "status %d", r2);
  res("exec an ELF binary from the mount", r2 == 0, buf);
  // statfs.
  struct statfs sf;
  int s = statfs(D, &sf);
  snprintf(buf, sizeof buf, "%s type=0x%lx blocks=%lu bfree=%lu", s ? er() : "", (unsigned long)sf.f_type, (unsigned long)sf.f_blocks, (unsigned long)sf.f_bfree);
  res("statfs", s == 0 && sf.f_blocks > 0, buf);
  // fallocate.
  fd = open(p("fa"), O_RDWR | O_CREAT | O_TRUNC, 0644);
  s = fallocate(fd, 0, 0, 1 << 20);
  struct stat sb; fstat(fd, &sb);
  snprintf(buf, sizeof buf, "%s size=%ld", s ? er() : "ok", (long)sb.st_size);
  res("fallocate 1 MiB", s == 0 && sb.st_size == 1 << 20, buf);
  close(fd);
  // utimes.
  struct timeval tv[2] = {{1000000000, 0}, {1000000000, 0}};
  s = utimes(p("mm"), tv); stat(p("mm"), &sb);
  snprintf(buf, sizeof buf, "%s mtime=%ld", s ? er() : "ok", (long)sb.st_mtime);
  res("utimes to 2001", s == 0 && sb.st_mtime == 1000000000, buf);
  // O_APPEND from two descriptors.
  put(p("ap"), "");
  fd = open(p("ap"), O_WRONLY | O_APPEND); fd2 = open(p("ap"), O_WRONLY | O_APPEND);
  write(fd, "aaaa", 4); write(fd2, "bbbb", 4); write(fd, "cccc", 4); close(fd); close(fd2);
  stat(p("ap"), &sb);
  snprintf(buf, sizeof buf, "size=%ld (want 12)", (long)sb.st_size);
  res("O_APPEND from two descriptors", sb.st_size == 12, buf);
  // O_TMPFILE.
  fd = open(D, O_TMPFILE | O_RDWR, 0600);
  res("O_TMPFILE", fd >= 0, fd < 0 ? er() : "");
  if (fd >= 0) close(fd);
  // Long name (255 bytes) and a non-UTF-8 name.
  char ln[256]; memset(ln, 'n', 255); ln[255] = 0;
  s = put(p(ln), "x");
  res("255-byte file name", s == 0 && access(p(ln), F_OK) == 0, s ? er() : "");
  char bad[] = {'b', 'a', 'd', (char)0xff, (char)0xfe, '.', 't', 'x', 't', 0};
  s = put(p(bad), "x");
  res("non-UTF-8 file name", s == 0 && access(p(bad), F_OK) == 0, s ? er() : "");
  // Deep tree.
  char deep[8192]; snprintf(deep, sizeof deep, "%s/deep", D); mkdir(deep, 0755);
  int depth = 0;
  for (; depth < 64; depth++) { strcat(deep, "/d"); if (mkdir(deep, 0755) && errno != EEXIST) break; }
  strcat(deep, "/leaf"); s = put(deep, "x");
  snprintf(buf, sizeof buf, "depth=%d %s", depth, s ? er() : "");
  res("deep tree, 64 levels, plus a leaf file", depth == 64 && s == 0, buf);
  // A file larger than one request: 8 MiB written and read in 4 MiB chunks.
  size_t big = 8 << 20; char *bb = malloc(big), *bc = malloc(big);
  for (size_t i = 0; i < big; i++) bb[i] = (char)(i * 31 + 7);
  fd = open(p("big"), O_RDWR | O_CREAT | O_TRUNC, 0644);
  ssize_t w = write(fd, bb, 4 << 20); w += write(fd, bb + (4 << 20), 4 << 20);
  lseek(fd, 0, SEEK_SET); ssize_t rd = 0, n; while ((n = read(fd, bc + rd, big - rd)) > 0) rd += n;
  snprintf(buf, sizeof buf, "wrote %zd read %zd", w, rd);
  res("8 MiB file, 4 MiB writes and reads", w == (ssize_t)big && rd == (ssize_t)big && memcmp(bb, bc, big) == 0, buf);
  close(fd);
  // A directory of 10,000 files: create, then readdir.
  char many[4096]; snprintf(many, sizeof many, "%s/many", D); mkdir(many, 0755);
  double t0 = now();
  for (int i = 0; i < 10000; i++) { char f[4200]; snprintf(f, sizeof f, "%s/f%05d", many, i); int q = open(f, O_WRONLY | O_CREAT, 0644); if (q >= 0) close(q); }
  double t1 = now();
  DIR *dd = opendir(many); int cnt = 0; struct dirent *de;
  while (dd && (de = readdir(dd))) cnt++;
  if (dd) closedir(dd);
  double t2 = now();
  snprintf(buf, sizeof buf, "create %.1f s, readdir %.3f s, %d entries", t1 - t0, t2 - t1, cnt);
  res("10,000-entry directory", cnt == 10002, buf);
  // Parallel I/O: 8 processes each read a 1 MiB file 64 times; compare with one process.
  for (int i = 0; i < 8; i++) { char f[64]; snprintf(f, sizeof f, "par%d", i); fd = open(p(f), O_WRONLY | O_CREAT | O_TRUNC, 0644); write(fd, bb, 1 << 20); close(fd); }
  for (int procs = 1; procs <= 8; procs *= 8) {
    t0 = now();
    for (int k = 0; k < procs; k++) if (fork() == 0) {
      char f[64]; snprintf(f, sizeof f, "par%d", k);
      for (int j = 0; j < 64; j++) { int q = open(p(f), O_RDONLY | O_DIRECT); if (q < 0) q = open(p(f), O_RDONLY); posix_fadvise(q, 0, 0, POSIX_FADV_DONTNEED); while (read(q, bc, 1 << 20) > 0) {} close(q); }
      _exit(0);
    }
    while (wait(NULL) > 0) {}
    double t = now() - t0;
    snprintf(buf, sizeof buf, "%d procs: %.2f s, %.0f MB/s total", procs, t, procs * 64.0 / t);
    res(procs == 1 ? "parallel read, 1 process x 64 MiB" : "parallel read, 8 processes x 64 MiB", 1, buf);
  }
  for (int procs = 1; procs <= 8; procs *= 8) {
    t0 = now();
    for (int k = 0; k < procs; k++) if (fork() == 0) {
      for (int j = 0; j < 200; j++) { char f[64]; snprintf(f, sizeof f, "pw%d-%d", k, j); int q = open(p(f), O_WRONLY | O_CREAT | O_TRUNC, 0644); write(q, "x", 1); close(q); unlink(p(f)); }
      _exit(0);
    }
    while (wait(NULL) > 0) {}
    double t = now() - t0;
    snprintf(buf, sizeof buf, "%d procs: %.2f s, %.0f create+write+unlink/s", procs, t, procs * 200 / t);
    res(procs == 1 ? "parallel small files, 1 process" : "parallel small files, 8 processes", 1, buf);
  }
  return 0;
}
