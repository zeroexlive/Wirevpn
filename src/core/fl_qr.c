/* fl_qr.c - see fl_qr.h. Byte mode, EC level M, versions 1..20. */
#include "fl_qr.h"

#include <stdlib.h>
#include <string.h>

/* EC level M tables, indexed by version (index 0 unused) */
static const int8_t ECC_PER_BLOCK[FL_QR_MAX_VERSION + 1] = {
    -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26
};
static const int8_t NUM_BLOCKS[FL_QR_MAX_VERSION + 1] = {
    -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16
};
/* alignment pattern centre coordinates per version (0-terminated) */
static const int8_t ALIGN[FL_QR_MAX_VERSION + 1][6] = {
    {0}, {0},
    {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42},
    {6, 26, 46}, {6, 28, 50}, {6, 30, 54}, {6, 32, 58}, {6, 34, 62},
    {6, 26, 46, 66}, {6, 26, 48, 70}, {6, 26, 50, 74}, {6, 30, 54, 78},
    {6, 30, 56, 82}, {6, 30, 58, 86}, {6, 34, 62, 90}
};

static int num_raw_data_modules(int ver) {
    int result = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
        int num_align = ver / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if (ver >= 7) result -= 36;
    }
    return result;
}

static int num_data_codewords(int ver) {
    return num_raw_data_modules(ver) / 8 - ECC_PER_BLOCK[ver] * NUM_BLOCKS[ver];
}

/* ------------------------------------------------------------ GF(256) */

static uint8_t gf_mul(uint8_t x, uint8_t y) {
    int z = 0;
    for (int i = 7; i >= 0; i--) {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        if (((y >> i) & 1) != 0) z ^= x;
    }
    return (uint8_t)z;
}

/* Reed-Solomon remainder of data[0..len) with the given ECC length */
static void rs_remainder(const uint8_t *data, int len, int ecc_len, uint8_t *out) {
    uint8_t gen[32];
    memset(gen, 0, sizeof gen);
    gen[ecc_len - 1] = 1;
    int root = 1;
    for (int i = 0; i < ecc_len; i++) {
        for (int j = 0; j < ecc_len; j++) {
            gen[j] = gf_mul(gen[j], (uint8_t)root);
            if (j + 1 < ecc_len) gen[j] ^= gen[j + 1];
        }
        root = gf_mul((uint8_t)root, 0x02);
    }
    memset(out, 0, (size_t)ecc_len);
    for (int i = 0; i < len; i++) {
        int factor = data[i] ^ out[0];
        memmove(out, out + 1, (size_t)ecc_len - 1);
        out[ecc_len - 1] = 0;
        for (int j = 0; j < ecc_len; j++) out[j] ^= gf_mul(gen[j], (uint8_t)factor);
    }
}

/* ------------------------------------------------------------ bitstream */

typedef struct {
    uint8_t buf[700];
    int bitlen;
} bitbuf;

static void bb_put(bitbuf *b, uint32_t val, int len) {
    for (int i = len - 1; i >= 0; i--) {
        int bit = (int)((val >> i) & 1);
        if (bit) b->buf[b->bitlen >> 3] |= (uint8_t)(0x80 >> (b->bitlen & 7));
        b->bitlen++;
    }
}

/* Build the interleaved data+ECC codewords for text at version ver.
 * Returns total codeword count, or -1 when it does not fit. */
static int build_codewords(const char *text, int len, int ver, uint8_t *out) {
    int data_cw = num_data_codewords(ver);
    int cap_bits = data_cw * 8;
    int len_bits = ver <= 9 ? 8 : 16;
    if (4 + len_bits + len * 8 > cap_bits) return -1;

    bitbuf b;
    memset(&b, 0, sizeof b);
    bb_put(&b, 0x4, 4);                       /* byte mode */
    bb_put(&b, (uint32_t)len, len_bits);
    for (int i = 0; i < len; i++) bb_put(&b, (uint8_t)text[i], 8);
    int term = cap_bits - b.bitlen;
    if (term > 4) term = 4;
    bb_put(&b, 0, term);
    bb_put(&b, 0, (8 - b.bitlen % 8) % 8);
    for (int pad = 0xEC; b.bitlen < cap_bits; pad ^= 0xEC ^ 0x11)
        bb_put(&b, (uint32_t)pad, 8);

    int blocks = NUM_BLOCKS[ver];
    int ecc_len = ECC_PER_BLOCK[ver];
    int short_len = data_cw / blocks;
    int long_blocks = data_cw % blocks;
    uint8_t ecc[16][32];
    const uint8_t *blk[16];
    int blk_len[16];
    int off = 0;
    for (int i = 0; i < blocks; i++) {
        blk_len[i] = short_len + (i >= blocks - long_blocks ? 1 : 0);
        blk[i] = b.buf + off;
        off += blk_len[i];
        rs_remainder(blk[i], blk_len[i], ecc_len, ecc[i]);
    }
    int o = 0;
    for (int i = 0; i <= short_len; i++)
        for (int j = 0; j < blocks; j++)
            if (i < blk_len[j]) out[o++] = blk[j][i];
    for (int i = 0; i < ecc_len; i++)
        for (int j = 0; j < blocks; j++) out[o++] = ecc[j][i];
    return o;
}

/* ------------------------------------------------------------ matrix */

typedef struct {
    int size;
    int8_t mod[FL_QR_MAX_SIZE * FL_QR_MAX_SIZE];   /* -1 unset, 0 light, 1 dark */
    uint8_t fn[FL_QR_MAX_SIZE * FL_QR_MAX_SIZE];   /* function module */
} matrix;

static void set_fn(matrix *m, int x, int y, int dark) {
    if (0 <= x && x < m->size && 0 <= y && y < m->size) {
        m->mod[y * m->size + x] = (int8_t)dark;
        m->fn[y * m->size + x] = 1;
    }
}

static void draw_format(matrix *m, int mask) {
    int data = mask;   /* EC level M format indicator is 00 */
    int rem = data;
    for (int i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    int bits = ((data << 10) | rem) ^ 0x5412;
    for (int i = 0; i <= 5; i++) set_fn(m, 8, i, (bits >> i) & 1);
    set_fn(m, 8, 7, (bits >> 6) & 1);
    set_fn(m, 8, 8, (bits >> 7) & 1);
    set_fn(m, 7, 8, (bits >> 8) & 1);
    for (int i = 9; i < 15; i++) set_fn(m, 14 - i, 8, (bits >> i) & 1);
    for (int i = 0; i < 8; i++) set_fn(m, m->size - 1 - i, 8, (bits >> i) & 1);
    for (int i = 8; i < 15; i++) set_fn(m, 8, m->size - 15 + i, (bits >> i) & 1);
    set_fn(m, 8, m->size - 8, 1);   /* dark module */
}

static void draw_function(matrix *m, int ver) {
    int size = m->size;
    for (int i = 0; i < size; i++) {
        set_fn(m, 6, i, i % 2 == 0);
        set_fn(m, i, 6, i % 2 == 0);
    }
    /* finder patterns with separators */
    static const int corners[3][2] = {{3, 3}, {0, 3}, {3, 0}};   /* offsets from edges */
    for (int c = 0; c < 3; c++) {
        int cx = corners[c][0] == 3 ? 3 : size - 4;
        int cy = corners[c][1] == 3 ? 3 : size - 4;
        for (int dy = -4; dy <= 4; dy++)
            for (int dx = -4; dx <= 4; dx++) {
                int d = abs(dx) > abs(dy) ? abs(dx) : abs(dy);
                if (d != 2 && d != 4) set_fn(m, cx + dx, cy + dy, 1);
                else set_fn(m, cx + dx, cy + dy, 0);
            }
    }
    /* alignment patterns */
    const int8_t *pos = ALIGN[ver];
    int n = 0;
    while (n < 6 && pos[n]) n++;
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++) {
            if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0)) continue;
            for (int dy = -2; dy <= 2; dy++)
                for (int dx = -2; dx <= 2; dx++) {
                    int d = abs(dx) > abs(dy) ? abs(dx) : abs(dy);
                    set_fn(m, pos[j] + dx, pos[i] + dy, d != 1);
                }
        }
    draw_format(m, 0);   /* reserve format modules */
    if (ver >= 7) {
        int rem = ver;
        for (int i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        int bits = (ver << 12) | rem;
        for (int i = 0; i < 18; i++) {
            int bit = (bits >> i) & 1;
            set_fn(m, size - 11 + i % 3, i / 3, bit);
            set_fn(m, i / 3, size - 11 + i % 3, bit);
        }
    }
}

static int mask_bit(int mask, int x, int y) {
    switch (mask) {
    case 0: return (x + y) % 2 == 0;
    case 1: return y % 2 == 0;
    case 2: return x % 3 == 0;
    case 3: return (x + y) % 3 == 0;
    case 4: return (x / 3 + y / 2) % 2 == 0;
    case 5: return (x * y) % 2 + (x * y) % 3 == 0;
    case 6: return ((x * y) % 2 + (x * y) % 3) % 2 == 0;
    case 7: return ((x + y) % 2 + (x * y) % 3) % 2 == 0;
    }
    return 0;
}

static void place_data(matrix *m, const uint8_t *cw, int cw_len, int mask) {
    int size = m->size;
    int i = 0;   /* bit index */
    for (int right = size - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < size; vert++) {
            for (int j = 0; j < 2; j++) {
                int x = right - j;
                int upward = ((right + 1) & 2) == 0;
                int y = upward ? size - 1 - vert : vert;
                if (!m->fn[y * size + x]) {
                    int bit = 0;
                    if (i < cw_len * 8) bit = (cw[i >> 3] >> (7 - (i & 7))) & 1;
                    m->mod[y * size + x] = (int8_t)(bit ^ mask_bit(mask, x, y));
                    i++;
                }
            }
        }
    }
}

/* ------------------------------------------------------------ penalty */

static void finder_add_history(int run, int hist[7], int size) {
    if (hist[0] == 0) run += size;   /* pad with virtual light border */
    memmove(hist + 1, hist, 6 * sizeof(int));
    hist[0] = run;
}

static int finder_count(const int hist[7]) {
    int n = hist[1];
    int core = n > 0 && hist[2] == n && hist[3] == n * 3 && hist[4] == n && hist[5] == n;
    return (core && hist[0] >= n * 4 && hist[6] >= n) +
           (core && hist[6] >= n * 4 && hist[0] >= n);
}

static int finder_terminate(int color, int run, int hist[7], int size) {
    if (color) {
        finder_add_history(run, hist, size);
        run = 0;
    }
    run += size;
    finder_add_history(run, hist, size);
    return finder_count(hist);
}

static int penalty(const matrix *m) {
    int size = m->size;
    int result = 0;
    /* runs + finder-like patterns, rows then columns */
    for (int pass = 0; pass < 2; pass++) {
        for (int a = 0; a < size; a++) {
            int color = 0, run = 0;
            int hist[7] = {0};
            for (int b = 0; b < size; b++) {
                int cur = pass == 0 ? m->mod[a * size + b] : m->mod[b * size + a];
                if (cur == color) {
                    run++;
                    if (run == 5) result += 3;
                    else if (run > 5) result += 1;
                } else {
                    finder_add_history(run, hist, size);
                    if (!color) result += finder_count(hist) * 40;
                    color = cur;
                    run = 1;
                }
            }
            result += finder_terminate(color, run, hist, size) * 40;
        }
    }
    /* 2x2 blocks */
    for (int y = 0; y < size - 1; y++)
        for (int x = 0; x < size - 1; x++) {
            int c = m->mod[y * size + x];
            if (c == m->mod[y * size + x + 1] && c == m->mod[(y + 1) * size + x] &&
                c == m->mod[(y + 1) * size + x + 1])
                result += 3;
        }
    /* dark ratio */
    int dark = 0;
    for (int i = 0; i < size * size; i++) dark += m->mod[i] == 1;
    int total = size * size;
    int k = (int)((labs((long)dark * 20 - (long)total * 10) + total - 1) / total) - 1;
    if (k > 0) result += k * 10;
    return result;
}

/* ------------------------------------------------------------ public */

int fl_qr_encode(const char *text, fl_qr *out) {
    if (!text || !*text || !out) return -1;
    int len = (int)strlen(text);
    uint8_t cw[1100];
    int cw_len = -1, ver = 0;
    for (ver = 1; ver <= FL_QR_MAX_VERSION; ver++) {
        cw_len = build_codewords(text, len, ver, cw);
        if (cw_len >= 0) break;
    }
    if (cw_len < 0) return -1;

    matrix base;
    memset(&base, 0, sizeof base);
    base.size = ver * 4 + 17;
    for (int i = 0; i < base.size * base.size; i++) base.mod[i] = -1;
    draw_function(&base, ver);

    int best_mask = 0, best_pen = -1;
    matrix best = base;
    for (int mask = 0; mask < 8; mask++) {
        matrix m = base;
        place_data(&m, cw, cw_len, mask);
        draw_format(&m, mask);
        int pen = penalty(&m);
        if (best_pen < 0 || pen < best_pen) {
            best_pen = pen;
            best_mask = mask;
            best = m;
        }
    }
    (void)best_mask;
    out->version = ver;
    out->size = base.size;
    memset(out->modules, 0, sizeof out->modules);
    for (int i = 0; i < base.size * base.size; i++)
        out->modules[i] = best.mod[i] == 1;
    return 0;
}

int fl_qr_module(const fl_qr *qr, int x, int y) {
    if (!qr || x < 0 || y < 0 || x >= qr->size || y >= qr->size) return 0;
    return qr->modules[y * qr->size + x];
}
