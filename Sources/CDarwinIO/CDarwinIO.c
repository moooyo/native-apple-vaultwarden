#include "CDarwinIO.h"

#include <sys/fcntl.h>

int openvault_open_dprotected(
    const char *path,
    int flags,
    int protection_class,
    int dpflags,
    mode_t mode
) {
    return open_dprotected_np(path, flags, protection_class, dpflags, mode);
}
