/* The volatile pointer must be relocated before this function can read it. */
static const int expected = 73;
static const int *volatile answer = &expected;

int interp_main(unsigned long argc)
{
    return argc == 2 ? *answer : 1;
}
