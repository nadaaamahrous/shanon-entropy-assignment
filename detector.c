#include "detector.h"

/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    (void)buf; (void)len;
    return 0.0;
}

int looks_encrypted(const char *path, double threshold)
{
    (void)path; (void)threshold;
    return -1;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    (void)dir; (void)threshold; (void)flagged; (void)max;
    return 0;
}
