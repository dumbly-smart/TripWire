#define _GNU_SOURCE
#include "trace_output.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

FILE *open_trace_output(const char *path)
{
    const struct open_how how = {
        .flags = O_PATH | O_DIRECTORY | O_CLOEXEC,
        .resolve = RESOLVE_NO_SYMLINKS,
    };
    struct stat st;
    const char *parent = ".", *name = path;
    char *copy, *slash;
    int dirfd, fd, saved_errno;
    FILE *stream = NULL;

    if (strcmp(path, "-") == 0)
        return stdout;

    copy = strdup(path);
    if (!copy)
        return NULL;
    slash = strrchr(copy, '/');
    if (slash) {
        *slash = '\0';
        name = slash + 1;
        parent = slash == copy ? "/" : copy;
    }

    /* Pin the directory we check. Never follow a symlink in its path or
     * create logs where the monitored account can replace their names. */
    dirfd = syscall(SYS_openat2, AT_FDCWD, parent, &how, sizeof(how));
    if (dirfd < 0 || fstat(dirfd, &st) < 0)
        goto out;
    if (st.st_uid != geteuid() || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        errno = EACCES;
        goto out;
    }
    fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        goto out;
    stream = fdopen(fd, "w");
    if (!stream) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
    }
out:
    saved_errno = errno;
    if (dirfd >= 0)
        close(dirfd);
    free(copy);
    errno = saved_errno;
    return stream;
}
