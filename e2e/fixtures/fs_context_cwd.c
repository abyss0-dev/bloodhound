/* Native, single-threaded chdir/fchdir oracle for a disposable guest only.
 * Operands must name an existing fixture-owned directory. No /proc enrichment.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x4000U
#endif

static int anchor(int fd) {
    struct stat st = {0};
    struct statx sx = {0};
    if (fstat(fd, &st) != 0 || syscall(SYS_statx, fd, "", AT_EMPTY_PATH,
            STATX_BASIC_STATS | STATX_MNT_ID_UNIQUE, &sx) != 0 ||
        !(sx.stx_mask & STATX_MNT_ID_UNIQUE) || st.st_ino != sx.stx_ino ||
        major(st.st_dev) != sx.stx_dev_major || minor(st.st_dev) != sx.stx_dev_minor)
        return 1;
    printf("{\"dev_major\":%u,\"dev_minor\":%u,\"ino\":%llu,\"mnt_id\":%llu}",
           major(st.st_dev), minor(st.st_dev), (unsigned long long)st.st_ino,
           (unsigned long long)sx.stx_mnt_id);
    return 0;
}

static int observe(const char *name, long rc, int expected_errno, int root) {
    int error = rc < 0 ? errno : 0;
    if ((expected_errno == 0 && rc != 0) || error != expected_errno) return 1;
    int cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cwd < 0) return 1;
    printf("{\"pid\":%d,\"syscall\":\"%s\",\"return_code\":%ld,\"errno\":%d,\"cwd\":",
           getpid(), name, rc, error);
    int failed = anchor(cwd);
    printf(",\"root\":");
    failed |= anchor(root);
    puts("}");
    close(cwd);
    return failed;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int original = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    int root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (original < 0 || root < 0) return 2;
    if (observe("chdir", syscall(SYS_chdir, argv[1]), 0, root) ||
        observe("fchdir", syscall(SYS_fchdir, original), 0, root) ||
        observe("fchdir", syscall(SYS_fchdir, -1), EBADF, root) ||
        observe("chdir", syscall(SYS_chdir, "/definitely-missing-bh-fixture"), ENOENT, root))
        return 1;
    close(original);
    close(root);
    return 0;
}
