#include "plan9_sys.h"

/* Binding function addresses in writable data exercises eager resolution,
 * including on SPARC64, where lazy PLT slots contain instructions. */
static int64_t (*volatile getpid_fn)(void) = plan9_getpid;
static int64_t (*volatile write_fn)(int64_t, const void *, size_t) = plan9_write;
static void (*volatile exit_fn)(int32_t) = plan9_exit;

#if defined(__x86_64__) || defined(__i386__)
__attribute__((force_align_arg_pointer))
#endif
void dynamic_main(void)
{
    static const char marker[] = "elf-dynamic-smoke-ok\n";
    int failed = getpid_fn() <= 0 || write_fn(1, marker, sizeof(marker) - 1) != sizeof(marker) - 1;
    exit_fn(failed);
    __builtin_unreachable();
}
