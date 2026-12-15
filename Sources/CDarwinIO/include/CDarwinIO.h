#ifndef OPENVAULT_CDARWIN_IO_H
#define OPENVAULT_CDARWIN_IO_H

#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Non-variadic C wrapper around Darwin's `open_dprotected_np` so Swift code can
/// create files atomically with an explicit iOS Data Protection class before writing.
int openvault_open_dprotected(
    const char *path,
    int flags,
    int protection_class,
    int dpflags,
    mode_t mode
);

#ifdef __cplusplus
}
#endif

#endif /* OPENVAULT_CDARWIN_IO_H */
