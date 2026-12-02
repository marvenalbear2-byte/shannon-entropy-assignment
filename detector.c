#include "detector.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

#define MAX_FILE_SIZE (1024 * 1024)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (size_t i = 0; i < 256; i++) {
        if (freq[i] == 0)
            continue;

        double p = (double)freq[i] / (double)len;
        entropy -= p * log2(p);
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buffer = malloc(MAX_FILE_SIZE);

    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_FILE_SIZE) {
        ssize_t n = read(fd, buffer + total,
                         MAX_FILE_SIZE - total);

        if (n < 0) {
            if (errno == EINTR)
                continue;

            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0) {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    return entropy >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *dp = opendir(dir);

    if (dp == NULL)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL) {

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);

        int slash = (dir_len > 0 && dir[dir_len - 1] != '/');

        char *full_path = malloc(dir_len + name_len + slash + 1);

        if (full_path == NULL)
            continue;

        snprintf(full_path, dir_len + name_len + slash + 1,
                 "%s%s%s", dir, slash ? "/" : "", entry->d_name);

        struct stat st;

        if (lstat(full_path, &st) == 0 && S_ISREG(st.st_mode)) {

            if (looks_encrypted(full_path, threshold) == 1) {
                flagged[count] = full_path;
                count++;
                continue;
            }
        }

        free(full_path);
    }

    closedir(dp);

    return count;
}

/* Bonus: suspicious directory activity heuristic */
static int is_suspicious_directory(const char *dir)
{
    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    struct dirent *entry;
    struct stat st;
    char path[4096];
    int suspicious = 0;

    while ((entry = readdir(d)) != NULL) {
        if (entry->d_name[0] == '.')
            continue;

        int n = snprintf(path, sizeof(path), "%s/%s",
                         dir, entry->d_name);

        if (n < 0 || (size_t)n >= sizeof(path))
            continue;

        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;

        if (looks_encrypted(path, 7.0) == 1)
            suspicious++;
    }

    closedir(d);

    return suspicious >= 5;
}
