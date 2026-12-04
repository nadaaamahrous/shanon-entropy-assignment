#include "detector.h"

#include <dirent.h>     /* opendir, readdir, closedir */
#include <errno.h>      /* errno, EINTR */
#include <fcntl.h>      /* open, O_RDONLY, O_NOFOLLOW, O_NONBLOCK */
#include <math.h>       /* log2 */
#include <stdio.h>      /* snprintf */
#include <stdlib.h>     /* malloc, free */
#include <string.h>     /* strcmp, strdup */
#include <sys/stat.h>   /* fstat, lstat, S_ISREG */
#include <unistd.h>     /* read, close */

/* Only the first 1 MiB of each file is examined. */
#define MAX_READ ((size_t)1048576)

/* Longest full path we build in scan_dir (Linux's own limit is 4096). */
#define PATH_BUF_SIZE 4096

double shannon_entropy(const uint8_t *buf, size_t len)
{
    /* No data means no information. This also avoids dividing by zero. */
    if (buf == NULL || len == 0)
        return 0.0;

    /* Step 1: count how often each of the 256 possible byte values occurs. */
    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    /* Step 2: H = -sum(p * log2(p)), where p is the fraction of the data
     * made up of that byte value. */
    double h = 0.0;
    for (int b = 0; b < 256; b++) {
        if (counts[b] == 0)
            continue;               /* log2(0) is undefined, so skip it */
        double p = (double)counts[b] / (double)len;
        h -= p * log2(p);           /* log2(p) <= 0, so h only grows */
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    /* O_NOFOLLOW makes open() fail if path is a symlink.
     * O_NONBLOCK does nothing for regular files, but stops open() from
     * hanging forever if path is a named pipe (FIFO). */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    /* Ask about the file we actually opened (not the name, which could be
     * swapped for something else) and reject directories, devices, etc. */
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    /* 1 MiB is too big to put safely on the stack, so use the heap. */
    uint8_t *buf = malloc(MAX_READ);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    /* read() may return fewer bytes than requested, so keep going until the
     * buffer is full or the file ends. "MAX_READ - total" is the space left,
     * so we can never write past the end of buf. */
    size_t total = 0;
    int result = 0;
    while (total < MAX_READ) {
        ssize_t n = read(fd, buf + total, MAX_READ - total);
        if (n > 0) {
            total += (size_t)n;
        } else if (n == 0) {
            break;                  /* end of file */
        } else if (errno != EINTR) {
            result = -1;            /* a real read error */
            break;
        }
        /* EINTR: a signal interrupted read(), so loop and try again. */
    }

    /* An empty file (total == 0) stays 0, whatever the threshold is. */
    if (result == 0 && total > 0)
        result = shannon_entropy(buf, total) >= threshold ? 1 : 0;

    /* Success and read errors both end up here, so nothing leaks. */
    free(buf);
    close(fd);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    /* No room for any result, so there is nothing to do. */
    if (max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    /* "count < max" is checked first, so we stop as soon as flagged[] is
     * full and flagged[count] below is always inside the array. */
    while (count < max && (entry = readdir(d)) != NULL) {
        /* Skip the directory itself and its parent. */
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        /* Build "dir/name". snprintf returns the length it needed, so a
         * value >= the buffer size means the path was cut short: skip it. */
        char path[PATH_BUF_SIZE];
        int n = snprintf(path, sizeof path, "%s/%s", dir, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof path)
            continue;

        /* lstat() describes a symlink itself instead of following it, so
         * symlinks and subdirectories both fail the S_ISREG test. */
        struct stat st;
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;

        if (looks_encrypted(path, threshold) != 1)
            continue;

        /* path is reused on every loop, so store a heap copy of it.
         * The caller frees each copy. */
        char *copy = strdup(path);
        if (copy == NULL)
            break;                  /* out of memory: return what we have */
        flagged[count++] = copy;
    }

    closedir(d);
    return count;
}
