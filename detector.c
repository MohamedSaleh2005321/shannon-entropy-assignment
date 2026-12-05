#include "detector.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>
/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */


double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
    {
        freq[buf[i]]++;
    }

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / len;

            entropy -= p * log2(p);
        }
    }

    return entropy;
}



int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) == -1)
        return -1;

    if (!S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd == -1)
        return -1;

    uint8_t buffer[1024 * 1024];

    ssize_t bytes_read = read(fd, buffer, sizeof(buffer));

    if (bytes_read < 0)
    {
        close(fd);
        return -1;
    }

    if (close(fd) == -1)
        return -1;

    if (bytes_read == 0)
        return 0;

    double entropy = shannon_entropy(buffer, (size_t)bytes_read);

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

    while (count < max && (entry = readdir(dp)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);

        if (dir_len > SIZE_MAX - name_len - 2)
            continue;

        char *path = malloc(dir_len + name_len + 2);

        if (path == NULL)
            break;

        memcpy(path, dir, dir_len);
        path[dir_len] = '/';
        memcpy(path + dir_len + 1, entry->d_name, name_len + 1);

        struct stat st;

        if (lstat(path, &st) == -1 || !S_ISREG(st.st_mode))
        {
            free(path);
            continue;
        }

        int result = looks_encrypted(path, threshold);

        if (result == 1)
        {
            flagged[count] = path;
            count++;
        }
        else
        {
            free(path);
        }
    }

    closedir(dp);

    return count;
}

