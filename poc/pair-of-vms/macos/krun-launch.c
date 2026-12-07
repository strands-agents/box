// POC ONLY: thin libkrun launcher. One process = one microVM (krun_start_enter never returns).
// Usage: krun-launch (--root DIR | --rootdisk IMG.ext4) [--cpus N] [--mem MiB] [--fs TAG:PATH[:ro]]... [--vsock PORT:PATH[:listen]]...
//                    [--fsfwd TAG:SOCKET]... [--net tsi|none] [--env K=V]... [--workdir DIR] [--log N] -- CMD ARGS...
#include <libkrun.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

static void die(const char *what, int rc) { fprintf(stderr, "krun-launch: %s failed: %d\n", what, rc); exit(1); }
#define CK(call) do { int _r = (call); if (_r < 0) die(#call, _r); } while (0)

int main(int argc, char **argv) {
    const char *root = NULL, *rootdisk = NULL, *workdir = NULL, *net = "tsi";
    int cpus = 2, mem = 1024, log = 0;
    const char *fs[16]; int nfs = 0;
    const char *vs[16]; int nvs = 0;
    const char *fwd[8]; int nfwd = 0;
    const char *env[64]; int nenv = 0;
    int i = 1;
    for (; i < argc; i++) {
        if (!strcmp(argv[i], "--")) { i++; break; }
        else if (!strcmp(argv[i], "--root")) root = argv[++i];
        else if (!strcmp(argv[i], "--rootdisk")) rootdisk = argv[++i];
        else if (!strcmp(argv[i], "--cpus")) cpus = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--mem")) mem = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--fs")) fs[nfs++] = argv[++i];
        else if (!strcmp(argv[i], "--vsock")) vs[nvs++] = argv[++i];
        else if (!strcmp(argv[i], "--fsfwd")) fwd[nfwd++] = argv[++i];
        else if (!strcmp(argv[i], "--net")) net = argv[++i];
        else if (!strcmp(argv[i], "--env")) env[nenv++] = argv[++i];
        else if (!strcmp(argv[i], "--workdir")) workdir = argv[++i];
        else if (!strcmp(argv[i], "--log")) log = atoi(argv[++i]);
        else { fprintf(stderr, "unknown arg %s\n", argv[i]); return 2; }
    }
    if ((!root && !rootdisk) || i >= argc) { fprintf(stderr, "need --root or --rootdisk, and -- CMD\n"); return 2; }
    env[nenv] = NULL;
    CK(krun_set_log_level(log));
    int ctx = krun_create_ctx(); if (ctx < 0) die("create_ctx", ctx);
    CK(krun_set_vm_config(ctx, cpus, mem));
    if (rootdisk) {
        // The guest's own root is an ext4 image on virtio-blk; libkrun boots its init from a
        // throwaway virtio-fs root and switches to the disk.
        CK(krun_add_disk(ctx, "root", rootdisk, false));
        CK(krun_set_root_disk_remount(ctx, "/dev/vda", "ext4", NULL));
    } else {
        CK(krun_set_root(ctx, root));
    }
    for (int k = 0; k < nfs; k++) {
        char *s = strdup(fs[k]); char *tag = strtok(s, ":"); char *path = strtok(NULL, ":"); char *ro = strtok(NULL, ":");
        CK(krun_add_virtiofs3(ctx, tag, path, 0, ro && !strcmp(ro, "ro")));
    }
    for (int k = 0; k < nfwd; k++) {
        // virtio-fs whose FUSE requests the VMM forwards, unparsed, to a server on a Unix socket.
        char *s = strdup(fwd[k]); char *tag = strtok(s, ":"); char *sock = strtok(NULL, "");
        CK(krun_add_virtiofs_forward(ctx, tag, sock));
    }
    if (strcmp(net, "tsi")) {
        // No TSI: guest AF_INET/AF_UNIX sockets are NOT proxied through the host. vsock only.
        CK(krun_disable_implicit_vsock(ctx));
        CK(krun_add_vsock(ctx, 0));
    }
#ifdef __linux__
    if (!strncmp(net, "passt:", 6)) {
        // A real virtio-net NIC backed by a passt process on the host (userspace TCP/IP stack).
        uint8_t mac[6] = {0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xee};
        CK(krun_add_net_unixstream(ctx, net + 6, -1, mac, COMPAT_NET_FEATURES, NET_FLAG_DHCP_CLIENT));
    }
#endif
    for (int k = 0; k < nvs; k++) {
        char *s = strdup(vs[k]); int port = atoi(strtok(s, ":")); char *path = strtok(NULL, ":"); char *l = strtok(NULL, ":");
        CK(krun_add_vsock_port2(ctx, port, path, l && !strcmp(l, "listen")));
    }
    if (workdir) CK(krun_set_workdir(ctx, workdir));
    CK(krun_set_exec(ctx, argv[i], (const char *const *)&argv[i + 1], env));
    CK(krun_start_enter(ctx));
    return 0;
}
