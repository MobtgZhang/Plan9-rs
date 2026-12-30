#include "plan9_sys.h"

/* Binding function addresses in data exercises eager resolution,
 * including on SPARC64, where lazy PLT slots contain instructions. */
static int64_t (*volatile getpid_fn)(void) = plan9_getpid;
static int64_t (*volatile write_fn)(int64_t, const void *, size_t) = plan9_write;
static void (*volatile exit_fn)(int32_t) = plan9_exit;

static int64_t (*volatile open_fn)(const char *, uint32_t) = plan9_open;
static int64_t (*volatile read_fn)(int64_t, void *, size_t) = plan9_read;
static int64_t (*volatile close_fn)(int64_t) = plan9_close;
static uint32_t (*volatile const version_fn)(void) = plan9_sys_abi_version;
static unsigned char writable_byte;

static void check_direct_store(void)
{
    static const char before[] = "elf-relro-store-attempt\n";
    static const char after[] = "elf-relro-store-succeeded\n";
    uintptr_t target = (uintptr_t)&version_fn;
    __asm__ volatile("" : "+r"(target));
    write_fn(1, before, sizeof(before) - 1);
    *(volatile unsigned char *)target = 0;
    write_fn(1, after, sizeof(after) - 1);
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((force_align_arg_pointer))
#endif
void dynamic_main(void)
{
    static const char marker[] = "elf-dynamic-smoke-ok\n";
    int failed = getpid_fn() <= 0;
    int64_t fd = open_fn("/lib/libplan9sys.so.1", PLAN9_OREAD);
    if (fd < 0 || read_fn(fd, (void *)&version_fn, 1) >= 0
        || read_fn(fd, &writable_byte, 1) != 1 || writable_byte != 0x7f
        || version_fn() != PLAN9_SYS_ABI_VERSION) {
        failed = 1;
    }
    if (fd >= 0)
        close_fn(fd);
    if (!failed) {
        static const char sealed[] = "elf-relro-copyout-ok\n";
        write_fn(1, sealed, sizeof(sealed) - 1);
        fd = open_fn("/tmp/elf-relro-store", PLAN9_OREAD);
        if (fd >= 0) {
            close_fn(fd);
            check_direct_store();
            failed = 1;
        }
    }
    if (!failed && write_fn(1, marker, sizeof(marker) - 1) != sizeof(marker) - 1) {
        failed = 1;
    }
    exit_fn(failed);
    __builtin_unreachable();
}
