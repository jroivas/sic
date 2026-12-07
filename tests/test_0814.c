/* long double constants are exact, as GCC's, on every back end: literals,
 * and constant arithmetic in static initializers, computed as x87 arithmetic
 * (sic_ir::f80). The images are GCC's. */
#include <string.h>

static long double g = 0.1L;
static long double h = 1.0L / 3.0L;
static long double n = -2;
static long double tiny = 1e-4940L;
static long double big = 1.0L * 12345678901234567890ULL;
static long double arr[2] = { 0.1L, 1.0L / 3 };
static struct { int i; long double x; } st = { 7, 1.0L / 3.0L };

static int same(const long double *v, const unsigned char *want) { return memcmp(v, want, 10) == 0; }

int main(void) {
    static const unsigned char g_img[10] = { 0xcd,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xfb,0x3f };
    static const unsigned char h_img[10] = { 0xab,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xfd,0x3f };
    static const unsigned char n_img[10] = { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x00,0xc0 };
    static const unsigned char tiny_img[10] = { 0x62,0x8e,0x27,0x63,0x06,0x00,0x00,0x00,0x00,0x00 };
    static const unsigned char big_img[10] = { 0xd2,0x0a,0x1f,0xeb,0x8c,0xa9,0x54,0xab,0x3e,0x40 };
    if (!same(&g, g_img)) return 1;
    if (!same(&h, h_img)) return 2;
    if (!same(&n, n_img)) return 3;
    if (!same(&tiny, tiny_img)) return 4;
    if (!same(&big, big_img)) return 5;
    if (!same(&arr[0], g_img) || !same(&arr[1], h_img)) return 6;
    if (st.i != 7 || !same(&st.x, h_img)) return 7;
    if (sizeof(0.1L) != 16) return 8;
    return 0;
}
