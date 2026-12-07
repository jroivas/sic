/* long double computes in x87 80-bit precision on LLVM, as GCC's: run-time
 * arithmetic, conversions, sqrtl, varargs, members, parameters and results.
 * The images are GCC's. (Cranelift computes long double as a double:
 * .llvm-only.) */
#include <math.h>
#include <stdio.h>
#include <string.h>

static int same(long double v, const unsigned char *want) { return memcmp(&v, want, 10) == 0; }

struct S { char c; long double x; };

static long double third(long double a, long double b) { return a / b; }

int main(void) {
    static const unsigned char third_img[10] = { 0xab,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xfd,0x3f };
    static const unsigned char sum_img[10] = { 0x9a,0x99,0x99,0x99,0x99,0x99,0x99,0x99,0xfd,0x3f };
    static const unsigned char sqrt2_img[10] = { 0x84,0x64,0xde,0xf9,0x33,0xf3,0x04,0xb5,0xff,0x3f };
    volatile long double one = 1, three = 3, a = 0.1L, b = 0.2L, two = 2;

    if (!same(one / three, third_img)) return 1;
    if (!same(a + b, sum_img)) return 2;
    if (!same(sqrtl(two), sqrt2_img)) return 3;
    if (!same(third(one, three), third_img)) return 4;

    /* 64 significant bits: 2^63 + 1 and 1 + 2^-60 are exact. */
    volatile unsigned long long u = (1ULL << 63) + 1;
    long double x = u;
    if ((unsigned long long)x != u) return 5;
    volatile long double eps = 0x1p-60L;
    if (one + eps == one) return 6;

    /* double <-> long double. */
    volatile double d = 0.1;
    long double ld = d;
    if ((double)ld != d || ld == a) return 7;

    char s[64];
    snprintf(s, sizeof s, "%.20Lf", one / three);
    if (strcmp(s, "0.33333333333333333334") != 0) return 8;

    struct S st = { 'x', 0 };
    st.x = one / three;
    if (!same(st.x, third_img) || st.c != 'x') return 9;

    long double arr[3] = { 0.1L, 0.2L, 0 };
    arr[2] = arr[0] + arr[1];
    if (!same(arr[2], sum_img)) return 10;
    return 0;
}
