#include "plan9_sys.h"

/* Export a function the dependency's DT_INIT calls through relocation. */
static volatile unsigned phase;
void record_init(unsigned expected)
{
    phase = phase == expected ? expected + 1 : 99;
}

static void preinit(int argc, char **argv, char **envp)
{
    if (argc == 2 && argv[1][0] == 'i' && argv[2] == NULL && envp == argv + 3)
        record_init(0);
}
static void init(void)
{
    record_init(3);
}

typedef void (*entry)(int, char **, char **);
__attribute__((section(".preinit_array"), used))
static entry preinit_slot = preinit;
__attribute__((section(".init_array"), used))
static void (*init_slot)(void) = init;

static void fini_first(void)
{
    record_init(4);
}

static void fini_second(void)
{
    record_init(5);
}

__attribute__((section(".fini_array"), used))
static void (*fini_slots[])(void) = { fini_second, fini_first };

/* Use data relocations as in the other eager-link fixtures. */
static int64_t (*volatile write_fn)(int64_t, const void *, size_t) = plan9_write;
static void (*volatile exit_fn)(int32_t) = plan9_exit;
extern unsigned dependency_ready(void);
static unsigned (*volatile ready_fn)(void) = dependency_ready;

__attribute__((visibility("hidden")))
void init_main(const uintptr_t *stack)
{
    static const char markers[] = "elf-constructors-ok\nelf-finalizers-ok\n";
    plan9_run_initializers(stack);
    if (phase != 4 || ready_fn() != 2)
        exit_fn(1);
    plan9_run_finalizers(stack);
    if (phase != 8 || ready_fn() != 0)
        exit_fn(1);
    exit_fn(write_fn(1, markers, sizeof(markers) - 1) != sizeof(markers) - 1);
    __builtin_unreachable();
}
