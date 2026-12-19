/* Field helpers, SHAKE256, deterministic streams, packing, RNG.
 * Mirrors common.py: shake_ints rejection stream and base-Q packing
 * of Z_Q elements in groups of 8 are byte-identical to the Python. */
#include "calla.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

fe fe_pow(fe a, uint64_t e) {
    fe r = 1;
    while (e) {
        if (e & 1) r = fe_mul(r, a);
        a = fe_mul(a, a);
        e >>= 1;
    }
    return r;
}

/* ---- byte buffer ---- */
void buf_init(Buf *b) { b->data = NULL; b->len = b->cap = 0; }
void buf_free(Buf *b) { free(b->data); buf_init(b); }
void buf_append(Buf *b, const void *data, size_t n) {
    if (b->len + n > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->len + n) cap *= 2;
        b->data = realloc(b->data, cap);
        b->cap = cap;
    }
    memcpy(b->data + b->len, data, n);
    b->len += n;
}
void buf_append_buf(Buf *b, const Buf *src) {
    buf_append(b, src->data, src->len);
}

/* ---- Keccak-f1600 / SHAKE256 ---- */
static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const int KECCAK_RHO[25] = {
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
    25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14
};
static const int KECCAK_PI[25] = {
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2,
    12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4
};

static uint64_t rol64(uint64_t x, int n) {
    return n ? (x << n) | (x >> (64 - n)) : x;
}

static void keccak_f1600(uint64_t st[25]) {
    for (int round = 0; round < 24; round++) {
        uint64_t c[5], d[5], b[25];
        for (int x = 0; x < 5; x++)
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        for (int x = 0; x < 5; x++)
            d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
        for (int i = 0; i < 25; i++) st[i] ^= d[i % 5];
        for (int i = 0; i < 25; i++)
            b[KECCAK_PI[i]] = rol64(st[i], KECCAK_RHO[i]);
        for (int y = 0; y < 5; y++)
            for (int x = 0; x < 5; x++)
                st[x + 5 * y] = b[x + 5 * y]
                    ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
        st[0] ^= KECCAK_RC[round];
    }
}

#define SHAKE_RATE 136

typedef struct {
    uint64_t st[25];
    uint8_t block[SHAKE_RATE];
    int pos;          /* next byte to squeeze from block */
    int avail;        /* valid bytes in block */
} Shake;

static void shake_absorb(Shake *sh, const uint8_t *in, size_t inlen) {
    memset(sh->st, 0, sizeof sh->st);
    size_t off = 0;
    while (inlen - off >= SHAKE_RATE) {
        for (int i = 0; i < SHAKE_RATE; i++)
            sh->st[i / 8] ^= (uint64_t)in[off + i] << (8 * (i % 8));
        keccak_f1600(sh->st);
        off += SHAKE_RATE;
    }
    size_t rem = inlen - off;
    for (size_t i = 0; i < rem; i++)
        sh->st[i / 8] ^= (uint64_t)in[off + i] << (8 * (i % 8));
    sh->st[rem / 8] ^= 0x1FULL << (8 * (rem % 8));   /* SHAKE suffix */
    sh->st[(SHAKE_RATE - 1) / 8]
        ^= 0x80ULL << (8 * ((SHAKE_RATE - 1) % 8));
    keccak_f1600(sh->st);
    sh->pos = 0;
    sh->avail = 0;
}

static void shake_squeeze(Shake *sh, uint8_t *out, size_t n) {
    size_t done = 0;
    while (done < n) {
        if (sh->pos >= sh->avail) {
            if (sh->avail) keccak_f1600(sh->st);
            for (int i = 0; i < SHAKE_RATE; i++)
                sh->block[i] = (uint8_t)(sh->st[i / 8] >> (8 * (i % 8)));
            sh->pos = 0;
            sh->avail = SHAKE_RATE;
        }
        size_t take = n - done < (size_t)(sh->avail - sh->pos)
                    ? n - done : (size_t)(sh->avail - sh->pos);
        memcpy(out + done, sh->block + sh->pos, take);
        sh->pos += take;
        done += take;
    }
}

void shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    Shake sh;
    shake_absorb(&sh, in, inlen);
    shake_squeeze(&sh, out, outlen);
}

void shake_ints(const uint8_t *tag, size_t taglen, int count,
                uint64_t mod, uint64_t *out) {
    /* Same stream as common.py: blocks shake(tag || counter32le),
     * 65536 bytes each, candidates of nbytes masked to bit_length.
     * Squeezed on demand instead of generating whole blocks. */
    int bits = 0;
    for (uint64_t m = mod; m; m >>= 1) bits++;
    int nbytes = (bits + 7) / 8 + 1;
    uint64_t mask = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
    int got = 0;
    uint32_t counter = 0;
    uint8_t *input = malloc(taglen + 4);
    memcpy(input, tag, taglen);
    while (got < count) {
        input[taglen] = counter & 0xFF;
        input[taglen + 1] = (counter >> 8) & 0xFF;
        input[taglen + 2] = (counter >> 16) & 0xFF;
        input[taglen + 3] = (counter >> 24) & 0xFF;
        counter++;
        Shake sh;
        shake_absorb(&sh, input, taglen + 4);
        for (int i = 0; i + nbytes < 65536 && got < count; i += nbytes) {
            uint8_t cand[8];
            shake_squeeze(&sh, cand, nbytes);
            uint64_t v = 0;
            for (int j = nbytes - 1; j >= 0; j--) v = (v << 8) | cand[j];
            v &= mask;
            if (v < mod) out[got++] = v;
        }
    }
    free(input);
}

void hash_to_field(const char *tag, const uint8_t *data, size_t datalen,
                   int count, fe *out) {
    uint8_t digest[32];
    shake256(data, datalen, digest, 32);
    size_t taglen = strlen(tag);
    uint8_t *full = malloc(taglen + 1 + 32);
    memcpy(full, tag, taglen);
    full[taglen] = '|';
    memcpy(full + taglen + 1, digest, 32);
    shake_ints(full, taglen + 33, count, Q, out);
    free(full);
}

/* ---- base-Q packing, groups of 8 (273 bits/group) ---- */
static int group_bits(int n) { return 34 * n + 1; }  /* bit_length(Q^n) */

size_t pack_field_len(int count) {
    size_t bits = 0;
    for (int i = 0; i < count; i += 8) {
        int n = count - i < 8 ? count - i : 8;
        bits += group_bits(n);
    }
    return (bits + 7) / 8;
}

void pack_field_elems(const fe *vals, int count, Buf *out) {
    size_t total = pack_field_len(count);
    size_t start = out->len;
    if (out->len + total > out->cap) {
        size_t cap = out->cap ? out->cap : 256;
        while (cap < out->len + total) cap *= 2;
        out->data = realloc(out->data, cap);
        out->cap = cap;
    }
    uint8_t *bytes = out->data + start;
    memset(bytes, 0, total);
    out->len += total;
    size_t bitpos = 0;
    for (int i = 0; i < count; i += 8) {
        int n = count - i < 8 ? count - i : 8;
        /* g = sum vals[i+j] * Q^j as 5 little-endian 64-bit limbs */
        uint64_t g[5] = {0};
        for (int j = n - 1; j >= 0; j--) {
            unsigned __int128 carry = vals[i + j];
            for (int k = 0; k < 5; k++) {
                unsigned __int128 cur = (unsigned __int128)g[k] * Q + carry;
                g[k] = (uint64_t)cur;
                carry = cur >> 64;
            }
        }
        int bits = group_bits(n);
        size_t byte_off = bitpos / 8;
        int bit_off = bitpos % 8;
        for (int k = 0; k < 5 && 64 * k < bits; k++) {
            uint64_t limb = g[k];
            if (64 * (k + 1) > bits)
                limb &= (1ULL << (bits - 64 * k)) - 1;
            size_t p = byte_off + 8 * k;
            uint64_t shifted = limb << bit_off;
            for (int b = 0; b < 8 && p + b < total; b++)
                bytes[p + b] |= (uint8_t)(shifted >> (8 * b));
            if (bit_off && p + 8 < total)
                bytes[p + 8] |= (uint8_t)(limb >> (64 - bit_off));
        }
        bitpos += bits;
    }
}

/* ---- RNG ---- */
void rng_seed(Rng *r, uint64_t seed) {
    r->state = seed;
    r->has_spare = 0;
}
uint64_t rng_next(Rng *r) {                          /* splitmix64 */
    uint64_t z = (r->state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
fe rng_field(Rng *r) {
    for (;;) {
        uint64_t v = rng_next(r) & ((1ULL << 35) - 1);
        if (v < Q) return v;
    }
}
uint64_t rng_below(Rng *r, uint64_t n) {
    uint64_t mask = 1;
    while (mask < n) mask = (mask << 1) | 1;
    for (;;) {
        uint64_t v = rng_next(r) & mask;
        if (v < n) return v;
    }
}
int rng_bit(Rng *r) { return rng_next(r) & 1; }
double rng_double(Rng *r) {
    return (rng_next(r) >> 11) * (1.0 / 9007199254740992.0);
}
double rng_gauss(Rng *r) {                           /* Box-Muller */
    if (r->has_spare) {
        r->has_spare = 0;
        return r->spare;
    }
    double u, v, s;
    do {
        u = 2 * rng_double(r) - 1;
        v = 2 * rng_double(r) - 1;
        s = u * u + v * v;
    } while (s >= 1 || s == 0);
    double mul = sqrt(-2 * log(s) / s);
    r->spare = v * mul;
    r->has_spare = 1;
    return u * mul;
}
void rng_bytes(Rng *r, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = rng_next(r) & 0xFF;
}
