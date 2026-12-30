static volatile unsigned count;
extern void record_init(unsigned expected);
static void (*volatile record)(unsigned) = record_init;

void dependency_init(void)
{
    ++count;
    record(1);
}

static void init(void)
{
    ++count;
    record(2);
}

__attribute__((section(".init_array"), used))
static void (*init_slot)(void) = init;

static void fini(void)
{
    --count;
    record(6);
}

__attribute__((section(".fini_array"), used))
static void (*fini_slot)(void) = fini;

void dependency_fini(void)
{
    --count;
    record(7);
}

unsigned dependency_ready(void)
{
    return count;
}
