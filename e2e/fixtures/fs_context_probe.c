/* Internal syscall oracle for filesystem-context capture development.
 * This is not BehaviorEvent output. Operands must be fixture-owned paths.
 * Run: fs_context_probe DIRECTORY RELATIVE_FILE RELATIVE_SYMLINK
 * No files, mounts, namespaces, or process state are changed by this probe.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x00004000U
#endif

static int observe_stat(int fd, const char *path, int flags) {
    struct stat st = {0};
    struct statx sx = {0};
    int rc = syscall(SYS_newfstatat, fd, path, &st, flags);
    int error = rc < 0 ? errno : 0;
    printf("{\"syscall\":\"newfstatat\",\"return_code\":%d,\"errno\":%d", rc, error);
    if (rc == 0)
        printf(",\"dev_major\":%u,\"dev_minor\":%u,\"ino\":%llu",
               major(st.st_dev), minor(st.st_dev), (unsigned long long)st.st_ino);
    puts("}");

    int result = syscall(SYS_statx, fd, path, flags,
                         STATX_BASIC_STATS | STATX_MNT_ID, &sx);
    error = result < 0 ? errno : 0;
    printf("{\"syscall\":\"statx\",\"return_code\":%d,\"errno\":%d,\"mask\":%u",
           result, error, sx.stx_mask);
    if (result == 0) {
        if (sx.stx_mask & STATX_INO)
            printf(",\"ino\":%llu", (unsigned long long)sx.stx_ino);
        printf(",\"dev_major\":%u,\"dev_minor\":%u", sx.stx_dev_major, sx.stx_dev_minor);
        if (sx.stx_mask & STATX_MNT_ID)
            printf(",\"mnt_id\":%llu", (unsigned long long)sx.stx_mnt_id);
    }
    puts("}");
    if (rc || result || !(sx.stx_mask & STATX_INO) ||
        st.st_ino != sx.stx_ino || major(st.st_dev) != sx.stx_dev_major ||
        minor(st.st_dev) != sx.stx_dev_minor)
        return 1;

    sx = (struct statx){0};
    result = syscall(SYS_statx, fd, path, flags,
                     STATX_BASIC_STATS | STATX_MNT_ID_UNIQUE, &sx);
    printf("{\"syscall\":\"statx_unique\",\"return_code\":%d,\"errno\":%d,\"mask\":%u",
           result, result < 0 ? errno : 0, sx.stx_mask);
    if (result == 0 && (sx.stx_mask & STATX_MNT_ID_UNIQUE))
        printf(",\"mnt_id_unique\":%llu", (unsigned long long)sx.stx_mnt_id);
    puts("}");
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s DIRECTORY RELATIVE_FILE RELATIVE_SYMLINK\n", argv[0]);
        return 2;
    }
    int fd = open(argv[1], O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        perror("open fixture directory");
        return 2;
    }
    int failed = observe_stat(AT_FDCWD, ".", 0);
    failed |= observe_stat(AT_FDCWD, "/", 0);
    failed |= observe_stat(fd, "", AT_EMPTY_PATH);
    failed |= observe_stat(fd, argv[2], 0);
    failed |= observe_stat(fd, argv[3], AT_SYMLINK_NOFOLLOW);

    int rc = syscall(SYS_faccessat2, fd, argv[2], F_OK, 0);
    printf("{\"syscall\":\"faccessat2\",\"mode\":0,\"flags\":0,\"return_code\":%d,\"errno\":%d}\n",
           rc, rc < 0 ? errno : 0);
    failed |= rc != 0;
    char link[4096];
    long length = syscall(SYS_readlinkat, fd, argv[3], link, sizeof(link));
    printf("{\"syscall\":\"readlinkat\",\"return_code\":%ld,\"errno\":%d}\n",
           length, length < 0 ? errno : 0);
    failed |= length <= 0;
    rc = syscall(SYS_faccessat, fd, argv[2], R_OK);
    printf("{\"syscall\":\"faccessat\",\"mode\":%d,\"return_code\":%d,\"errno\":%d}\n",
           R_OK, rc, rc < 0 ? errno : 0);
    failed |= rc != 0;
    char operand[4096];
    int size = snprintf(operand, sizeof(operand), "%s/%s", argv[1], argv[2]);
    if (size < 0 || (size_t)size >= sizeof(operand)) {
        close(fd);
        return 2;
    }
    rc = syscall(SYS_access, operand, R_OK);
    printf("{\"syscall\":\"access\",\"mode\":%d,\"return_code\":%d,\"errno\":%d}\n",
           R_OK, rc, rc < 0 ? errno : 0);
    failed |= rc != 0;
    size = snprintf(operand, sizeof(operand), "%s/%s", argv[1], argv[3]);
    if (size < 0 || (size_t)size >= sizeof(operand)) {
        close(fd);
        return 2;
    }
    length = syscall(SYS_readlink, operand, link, sizeof(link));
    printf("{\"syscall\":\"readlink\",\"return_code\":%ld,\"errno\":%d}\n",
           length, length < 0 ? errno : 0);
    failed |= length <= 0;
    close(fd);
    return failed;
}
