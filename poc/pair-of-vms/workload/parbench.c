// PROTOTYPE: parallel file benchmarks on the boxfs mount, run in the agent VM.
// Usage: parbench DIR [ITER]
//   writers: P processes, each ITER x (create, write 1 byte, close, unlink), in one shared
//            directory and in one directory per process.
//   readers: 1,600 4 KiB files, then P processes each open, read and close its share of them,
//            after the 1 s entry and attribute TTL has expired (a FUSE open without keep_cache
//            drops the page cache, so every read reaches the server).
//   big:     one 256 MiB sequential write, then one sequential read, 1 MiB at a time.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}

static const int PROCS[] = {1, 2, 4, 8, 16};
#define NPROCS (int)(sizeof PROCS / sizeof PROCS[0])
#define READ_FILES 1600

static int run(int procs, void (*body)(int k, int procs, const char *d, int iter), const char *d, int iter) {
  int failed = 0;
  for (int k = 0; k < procs; k++)
    if (fork() == 0) {
      body(k, procs, d, iter);
      _exit(0);
    }
  int status;
  while (wait(&status) > 0)
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) failed++;
  return failed;
}

static void writer(int k, int procs, const char *d, int iter) {
  (void)procs;
  for (int j = 0; j < iter; j++) {
    char f[512];
    snprintf(f, sizeof f, "%s/pw%d-%d", d, k, j);
    int q = open(f, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (q < 0 || write(q, "x", 1) != 1) _exit(1);
    close(q);
    if (unlink(f) != 0) _exit(1);
  }
}

static void writer_own_dir(int k, int procs, const char *d, int iter) {
  char sub[512];
  snprintf(sub, sizeof sub, "%s/w%d", d, k);
  writer(k, procs, sub, iter);
}

static void reader(int k, int procs, const char *d, int iter) {
  (void)iter;
  char buf[8192];
  for (int i = k; i < READ_FILES; i += procs) {
    char f[512];
    snprintf(f, sizeof f, "%s/r/d%02d/f%04d", d, i % 16, i);
    int q = open(f, O_RDONLY);
    if (q < 0) _exit(1);
    ssize_t n, total = 0;
    while ((n = read(q, buf, sizeof buf)) > 0) total += n;
    close(q);
    if (total != 4096) _exit(1);
  }
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: parbench DIR [ITER]\n");
    return 2;
  }
  const char *d = argv[1];
  int iter = argc > 2 ? atoi(argv[2]) : 100;
  mkdir(d, 0755);
  char p[512];
  for (int k = 0; k < 16; k++) {
    snprintf(p, sizeof p, "%s/w%d", d, k);
    mkdir(p, 0755);
  }
  for (int shared = 1; shared >= 0; shared--)
    for (int i = 0; i < NPROCS; i++) {
      double t0 = now();
      int failed = run(PROCS[i], shared ? writer : writer_own_dir, d, iter);
      double t = now() - t0;
      printf("parbench writers %-8s P=%-2d %6.2f s %7.0f create+write+unlink/s%s\n",
             shared ? "one-dir" : "own-dir", PROCS[i], t, PROCS[i] * iter / t,
             failed ? " FAILED" : "");
      fflush(stdout);
    }

  char block[4096];
  memset(block, 'r', sizeof block);
  snprintf(p, sizeof p, "%s/r", d);
  mkdir(p, 0755);
  for (int k = 0; k < 16; k++) {
    snprintf(p, sizeof p, "%s/r/d%02d", d, k);
    mkdir(p, 0755);
  }
  for (int i = 0; i < READ_FILES; i++) {
    snprintf(p, sizeof p, "%s/r/d%02d/f%04d", d, i % 16, i);
    int q = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (q < 0 || write(q, block, sizeof block) != (ssize_t)sizeof block) {
      perror(p);
      return 1;
    }
    close(q);
  }
  for (int i = 0; i < NPROCS; i++) {
    usleep(1500 * 1000);
    double t0 = now();
    int failed = run(PROCS[i], reader, d, iter);
    double t = now() - t0;
    printf("parbench readers 4KiB     P=%-2d %6.2f s %7.0f open+read+close/s%s\n", PROCS[i], t,
           READ_FILES / t, failed ? " FAILED" : "");
    fflush(stdout);
  }

  size_t chunk = 1 << 20, count = 256;
  char *big = malloc(chunk);
  memset(big, 'b', chunk);
  snprintf(p, sizeof p, "%s/big.bin", d);
  double t0 = now();
  int q = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  size_t done = 0;
  for (size_t i = 0; q >= 0 && i < count; i++)
    if (write(q, big, chunk) == (ssize_t)chunk) done += chunk;
  if (q >= 0) {
    fsync(q);
    close(q);
  }
  double t = now() - t0;
  printf("parbench big write        P=1  %6.2f s %7.0f MB/s%s\n", t, done / t / 1e6,
         done == chunk * count ? "" : " FAILED");
  usleep(1500 * 1000);
  t0 = now();
  q = open(p, O_RDONLY);
  done = 0;
  ssize_t n;
  while (q >= 0 && (n = read(q, big, chunk)) > 0) done += n;
  if (q >= 0) close(q);
  t = now() - t0;
  printf("parbench big read         P=1  %6.2f s %7.0f MB/s%s\n", t, done / t / 1e6,
         done == chunk * count ? "" : " FAILED");
  unlink(p);
  return 0;
}
