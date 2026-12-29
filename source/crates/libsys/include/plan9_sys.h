#ifndef PLAN9_SYS_H
#define PLAN9_SYS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLAN9_SYS_ABI_VERSION 1u
#define PLAN9_OREAD 0u
#define PLAN9_OWRITE 1u
#define PLAN9_ORDWR 2u
#define PLAN9_EBADFD (-4)
#define PLAN9_ENOENT (-12)
#define PLAN9_EROFS (-39)

/* Plan9-rs ELF system calls. Errors are returned as negative values.
 * Paths are NUL terminated. Buffers must remain mapped through the call.
 * File descriptor arguments must be in the range [0, INT32_MAX]. */
uint32_t plan9_sys_abi_version(void);
int64_t plan9_getpid(void);
int64_t plan9_open(const char *path, uint32_t mode);
int64_t plan9_create(const char *path, uint32_t mode, uint32_t permissions);
int64_t plan9_read(int64_t fd, void *data, size_t size);
int64_t plan9_write(int64_t fd, const void *data, size_t size);
int64_t plan9_close(int64_t fd);
/* Terminates the calling process. */
void plan9_exit(int32_t status);

#ifdef __cplusplus
}
#endif

#endif
