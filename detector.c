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

    #include <time.h>

typedef struct {
    char  *path;     
    double entropy;
    time_t mtime;
} snap_entry;

/* Entropy (first 1 MiB) and mtime of a regular file. 0 ok, -1 error. */
static int file_entropy(const char *path, double *out, time_t *mtime)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t counts[256] = {0};
    size_t total = 0;
    uint8_t buf[4096];

    while (total < MAX_READ) {
        size_t want = MAX_READ - total;
        if (want > sizeof buf)
            want = sizeof buf;

        ssize_t n = read(fd, buf, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;

        for (ssize_t i = 0; i < n; i++)
            counts[buf[i]]++;
        total += (size_t)n;
    }
    close(fd);

    *out = entropy_from_counts(counts, total);
    *mtime = st.st_mtime;
    return 0;
}

/* Record path/entropy/mtime of the regular files directly inside dir.
 * Never writes more than max entries. Returns the number stored. */
size_t snapshot_dir(const char *dir, snap_entry *out, size_t max)
{
    if (dir == NULL || out == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    size_t dir_len = strlen(dir);
    struct dirent *ent;

    while (count < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(ent->d_name);
        char *path = malloc(dir_len + 1 + name_len + 1);
        if (path == NULL)
            break;

        memcpy(path, dir, dir_len);
        path[dir_len] = '/';
        memcpy(path + dir_len + 1, ent->d_name, name_len + 1);

        struct stat st;
        double h;
        time_t mt;
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
            file_entropy(path, &h, &mt) != 0) {
            free(path);
            continue;
        }

        out[count].path = path;
        out[count].entropy = h;
        out[count].mtime = mt;
        count++;
    }

    closedir(d);
    return count;
}

void snapshot_free(snap_entry *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        free(s[i].path);
}


int dir_suspicious(const snap_entry *before, size_t nb,
                   const snap_entry *after, size_t na,
                   double low, double high,
                   time_t window, size_t min_files)
{
    if (min_files == 0)
        min_files = 1;

    size_t jumped = 0;
    time_t oldest = 0, newest = 0;

    for (size_t i = 0; i < na; i++) {
        if (after[i].entropy < high)
            continue;

        for (size_t j = 0; j < nb; j++) {
            if (strcmp(before[j].path, after[i].path) != 0)
                continue;

            if (before[j].entropy <= low) {
                if (jumped == 0 || after[i].mtime < oldest)
                    oldest = after[i].mtime;
                if (jumped == 0 || after[i].mtime > newest)
                    newest = after[i].mtime;
                jumped++;
            }
            break;
        }
    }

    return jumped >= min_files && (newest - oldest) <= window;
}

    closedir(d);
    return count;
}
