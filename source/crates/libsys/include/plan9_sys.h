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
#define PLAN9_AT_INIT 0x6000u
#define PLAN9_AT_FINI 0x6001u

static inline const uintptr_t *plan9_lifecycle_table(char **envp, uintptr_t tag)
{
    while (*envp != NULL)
        ++envp;
    const uintptr_t *auxv = (const uintptr_t *)(envp + 1);
    for (; auxv[0] != 0; auxv += 2) {
        if (auxv[0] == tag)
            return (const uintptr_t *)auxv[1];
    }
    return NULL;
}

/* Link with --dynamic-linker /lib/ld-plan9-init.so.1 and invoke this once
 * from the entry point with the original ELF stack, before calling main.
 * Initializers receive argc, argv, and envp in the platform C ABI. */
static inline void plan9_run_initializers(const uintptr_t *stack)
{
    typedef void (*initializer)(int, char **, char **);
    int argc = (int)stack[0];
    char **argv = (char **)(stack + 1);
    char **envp = argv + argc + 1;
    const uintptr_t *address = plan9_lifecycle_table(envp, PLAN9_AT_INIT);
    for (; address != NULL && *address != 0; ++address)
        ((initializer)*address)(argc, argv, envp);
}

/* Invoke once with the original ELF stack after main returns and before
 * calling plan9_exit. Finalizers have the signature void (void). */
static inline void plan9_run_finalizers(const uintptr_t *stack)
{
    typedef void (*finalizer)(void);
    char **envp = (char **)(stack + stack[0] + 2);
    const uintptr_t *address = plan9_lifecycle_table(envp, PLAN9_AT_FINI);
    for (; address != NULL && *address != 0; ++address)
        ((finalizer)*address)();
}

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
