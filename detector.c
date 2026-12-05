#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_READ ((size_t)1048576)
#define PATH_BUF_SIZE 4096

typedef struct {
    char *path;
    double entropy;
    time_t mtime;
} snap_entry;

static double entropy_from_counts(const size_t counts[256], size_t total)
{
    if (total == 0)
        return 0.0;

    double h = 0.0;

    for (int b = 0; b < 256; b++) {
        if (counts[b] == 0)
            continue;

        double p = (double)counts[b] / (double)total;
        h -= p * log2(p);
    }

    return h;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};

    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    return entropy_from_counts(counts, len);
}

int looks_encrypted(const char *path, double threshold)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    struct stat st;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ);

    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    int result = 0;

    while (total < MAX_READ) {
        ssize_t n = read(fd, buf + total, MAX_READ - total);

        if (n > 0) {
            total += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            result = -1;
            break;
        }
    }

    if (result == 0 && total > 0)
        result = shannon_entropy(buf, total) >= threshold ? 1 : 0;

    free(buf);
    close(fd);

    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);

    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        char path[PATH_BUF_SIZE];

        int n = snprintf(path, sizeof path, "%s/%s",
                         dir, entry->d_name);

        if (n < 0 || (size_t)n >= sizeof path)
            continue;

        struct stat st;

        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;

        if (looks_encrypted(path, threshold) != 1)
            continue;

        char *copy = strdup(path);

        if (copy == NULL)
            break;

        flagged[count++] = copy;
    }

    closedir(d);
    return count;
}

static int file_entropy(const char *path, double *out, time_t *mtime)
{
    if (path == NULL || out == NULL || mtime == NULL)
        return -1;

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
        if (strcmp(ent->d_name, ".") == 0 ||
            strcmp(ent->d_name, "..") == 0)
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

        if (lstat(path, &st) != 0 ||
            !S_ISREG(st.st_mode) ||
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
    if (s == NULL)
        return;

    for (size_t i = 0; i < n; i++)
        free(s[i].path);
}

int dir_suspicious(const snap_entry *before, size_t nb,
                   const snap_entry *after, size_t na,
                   double low, double high,
                   time_t window, size_t min_files)
{
    if (before == NULL || after == NULL)
        return 0;

    if (min_files == 0)
        min_files = 1;

    size_t jumped = 0;
    time_t oldest = 0;
    time_t newest = 0;

    for (size_t i = 0; i < na; i++) {
        if (after[i].entropy < high)
            continue;

        for (size_t j = 0; j < nb; j++) {
            if (before[j].path == NULL || after[i].path == NULL)
                continue;

            if (strcmp(before[j].path, after[i].path) != 0)
                continue;

            if (before[j].entropy <= low) {
                time_t mt = after[i].mtime;

                if (jumped == 0 || mt < oldest)
                    oldest = mt;

                if (jumped == 0 || mt > newest)
                    newest = mt;

                jumped++;
            }

            break;
        }
    }

    return jumped >= min_files &&
           (newest - oldest) <= window;
}
