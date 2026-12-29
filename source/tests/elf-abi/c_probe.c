#include "plan9_sys.h"

int plan9_c_probe(void)
{
    const char *file = "/tmp/libsys-source/c-probe";
    const char data[] = "C ABI";
    char result[sizeof(data)];

    if (plan9_sys_abi_version() != PLAN9_SYS_ABI_VERSION || plan9_getpid() <= 0)
        return 1;
    if (plan9_open("/tmp/libsys-source/missing", PLAN9_OREAD) != PLAN9_ENOENT)
        return 2;

    int64_t fd = plan9_create(file, PLAN9_OWRITE, 0600);
    if (fd < 0)
        return 3;
    int64_t invalid = fd + (INT64_C(1) << 32);
    if (plan9_read(invalid, result, sizeof(result)) != PLAN9_EBADFD ||
        plan9_write(invalid, data, sizeof(data)) != PLAN9_EBADFD ||
        plan9_close(invalid) != PLAN9_EBADFD)
        return 8;
    int64_t count = plan9_write(fd, data, sizeof(data));
    if (plan9_close(fd) != 0 || count != sizeof(data))
        return 4;

    fd = plan9_open(file, PLAN9_OREAD);
    if (fd < 0)
        return 5;
    count = plan9_read(fd, result, sizeof(result));
    if (plan9_close(fd) != 0 || count != sizeof(result))
        return 6;
    for (size_t i = 0; i < sizeof(data); ++i) {
        if (result[i] != data[i])
            return 7;
    }
    return 0;
}
