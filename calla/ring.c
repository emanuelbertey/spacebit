/* Ring arithmetic R_Q = Z_Q[X]/(X^128+1), naive exact convolution.
 * Python uses a 3-prime NTT + CRT; in C the naive form with
 * __int128 accumulation is exact for every operand range used here
 * (uniform x uniform sums stay below 2^76) and fast enough. */
#include "calla.h"

#include <string.h>

/* Reduce a signed 64-bit value mod Q without division
 * (2^34 = -1245 mod Q, applied twice). |v| < 2^62. */
static fe fe_from_i64(int64_t v) {
    int neg = v < 0;
    uint64_t t = neg ? (uint64_t)(-v) : (uint64_t)v;
    int64_t r = (int64_t)(t & ((1ULL << 34) - 1))
              - (int64_t)(1245ULL * (t >> 34));
    /* |r| < 2^45; one more round */
    int rneg = r < 0;
    uint64_t u = rneg ? (uint64_t)(-r) : (uint64_t)r;
    int64_t r2 = (int64_t)(u & ((1ULL << 34) - 1))
               - (int64_t)(1245ULL * (u >> 34));
    if (rneg) r2 = -r2;
    if (neg) r2 = -r2;
    if (r2 >= (int64_t)Q) r2 -= (int64_t)Q;
    if (r2 < 0) r2 += (int64_t)Q;
    return (fe)r2;
}

static fe fe_from_u128(unsigned __int128 p) {
    uint64_t hi = (uint64_t)(p >> 34);        /* p < 2^76 here */
    uint64_t lo = (uint64_t)p & ((1ULL << 34) - 1);
    return fe_from_i64((int64_t)lo - (int64_t)(1245ULL * hi));
}

void poly_mul_uniform(fe *out, const fe *a, const fe *b) {
    unsigned __int128 pos[D_RING] = {0}, neg[D_RING] = {0};
    for (int i = 0; i < D_RING; i++) {
        if (!a[i]) continue;
        for (int j = 0; j < D_RING; j++) {
            unsigned __int128 p = (unsigned __int128)a[i] * b[j];
            int k = i + j;
            if (k < D_RING) pos[k] += p;
            else neg[k - D_RING] += p;
        }
    }
    for (int k = 0; k < D_RING; k++) {
        out[k] = fe_sub(fe_from_u128(pos[k]), fe_from_u128(neg[k]));
    }
}

void poly_mul_small(fe *out, const fe *a, const int64_t *b) {
    /* |b| <= 2^20: each coefficient sum <= 128 * Q * 2^20 < 2^62. */
    int64_t acc[D_RING] = {0};
    for (int i = 0; i < D_RING; i++) {
        int64_t ai = (int64_t)a[i];
        if (!ai) continue;
        for (int j = 0; j < D_RING; j++) {
            if (!b[j]) continue;
            int k = i + j;
            int64_t p = ai * b[j];
            if (k < D_RING) acc[k] += p;
            else acc[k - D_RING] -= p;
        }
    }
    for (int k = 0; k < D_RING; k++) out[k] = fe_from_i64(acc[k]);
}

void poly_mul_small_small(int64_t *out, const int64_t *a, const int64_t *b) {
    int64_t acc[D_RING] = {0};
    for (int i = 0; i < D_RING; i++) {
        if (!a[i]) continue;
        for (int j = 0; j < D_RING; j++) {
            int k = i + j;
            int64_t p = a[i] * b[j];
            if (k < D_RING) acc[k] += p;
            else acc[k - D_RING] -= p;
        }
    }
    memcpy(out, acc, sizeof acc);
}

void matvec_small(fe *out, const fe *mat, int rows, int cols,
                  const int64_t *vec) {
    for (int r = 0; r < rows; r++) {
        fe acc[D_RING] = {0};
        for (int c = 0; c < cols; c++) {
            fe tmp[D_RING];
            poly_mul_small(tmp, mat + (r * cols + c) * D_RING,
                           vec + c * D_RING);
            for (int k = 0; k < D_RING; k++)
                acc[k] = fe_add(acc[k], tmp[k]);
        }
        memcpy(out + r * D_RING, acc, sizeof acc);
    }
}

void matvec_uniform(fe *out, const fe *mat, int rows, int cols,
                    const fe *vec) {
    for (int r = 0; r < rows; r++) {
        fe acc[D_RING] = {0};
        for (int c = 0; c < cols; c++) {
            fe tmp[D_RING];
            poly_mul_uniform(tmp, mat + (r * cols + c) * D_RING,
                             vec + c * D_RING);
            for (int k = 0; k < D_RING; k++)
                acc[k] = fe_add(acc[k], tmp[k]);
        }
        memcpy(out + r * D_RING, acc, sizeof acc);
    }
}

void dot_small(fe *out, const fe *a, int cols, const int64_t *vec) {
    matvec_small(out, a, 1, cols, vec);
}
void dot_uniform(fe *out, const fe *a, int cols, const fe *vec) {
    matvec_uniform(out, a, 1, cols, vec);
}

void scalar_mul_polys_small(fe *out, const int64_t *c, const fe *polys,
                            int cols) {
    for (int i = 0; i < cols; i++)
        poly_mul_small(out + i * D_RING, polys + i * D_RING, c);
}

void scalar_mul_mod_array(fe *out, fe coef, const fe *arr, int n) {
    for (int i = 0; i < n; i++) out[i] = fe_mul(coef, arr[i]);
}

void poly_add(fe *out, const fe *a, const fe *b) {
    for (int k = 0; k < D_RING; k++) out[k] = fe_add(a[k], b[k]);
}
void poly_sub(fe *out, const fe *a, const fe *b) {
    for (int k = 0; k < D_RING; k++) out[k] = fe_sub(a[k], b[k]);
}
void poly_neg(fe *out, const fe *a) {
    for (int k = 0; k < D_RING; k++) out[k] = fe_neg(a[k]);
}

/* ---- 3-prime NTT + CRT (ring.py) ---- */
#include <stdlib.h>

static const int64_t NTT_PRIMES[3] = {998244353, 1004535809, 469762049};
#define NTT_N 256

static int64_t mulmod_p(int64_t a, int64_t b, int64_t p, uint64_t mu) {
    uint64_t x = (uint64_t)a * (uint64_t)b;          /* < 2^60 */
    uint64_t q = (uint64_t)(((unsigned __int128)x * mu) >> 64);
    int64_t r = (int64_t)(x - q * (uint64_t)p);
    while (r >= p) r -= p;
    while (r < 0) r += p;
    return r;
}

static int64_t powmod_p(int64_t a, int64_t e, int64_t p) {
    uint64_t mu = (uint64_t)(((unsigned __int128)1 << 64) / (uint64_t)p);
    int64_t r = 1;
    while (e) {
        if (e & 1) r = mulmod_p(r, a, p, mu);
        a = mulmod_p(a, a, p, mu);
        e >>= 1;
    }
    return r;
}

/* Precomputed bit-reversal and twiddles per prime/direction. */
static int ntt_rev[NTT_N];
static int64_t ntt_roots[3][2][NTT_N];   /* [prime][invert][stage offset] */
static int64_t ntt_inv_n[3];
static int ntt_ready = 0;

static void ntt_init(void) {
    if (ntt_ready) return;
    for (int i = 0; i < NTT_N; i++) {
        int r = 0;
        for (int b = 0; b < 8; b++) r = (r << 1) | ((i >> b) & 1);
        ntt_rev[i] = r;
    }
    for (int pi = 0; pi < 3; pi++) {
        int64_t p = NTT_PRIMES[pi];
        uint64_t mu = (uint64_t)(((unsigned __int128)1 << 64) / (uint64_t)p);
        ntt_inv_n[pi] = powmod_p(NTT_N, p - 2, p);
        for (int inv = 0; inv < 2; inv++) {
            int off = 0;
            for (int len = 2; len <= NTT_N; len <<= 1) {
                int64_t wlen = powmod_p(3, (p - 1) / len, p);
                if (inv) wlen = powmod_p(wlen, p - 2, p);
                int64_t w = 1;
                for (int j = 0; j < len / 2; j++) {
                    ntt_roots[pi][inv][off + j] = w;
                    w = mulmod_p(w, wlen, p, mu);
                }
                off += len / 2;
            }
        }
    }
    ntt_ready = 1;
}

static void ntt256(int64_t a[NTT_N], int pi, int invert) {
    ntt_init();
    int64_t p = NTT_PRIMES[pi];
    uint64_t mu = (uint64_t)(((unsigned __int128)1 << 64) / (uint64_t)p);
    for (int i = 0; i < NTT_N; i++) {
        int j = ntt_rev[i];
        if (i < j) {
            int64_t t = a[i]; a[i] = a[j]; a[j] = t;
        }
    }
    int off = 0;
    for (int len = 2; len <= NTT_N; len <<= 1) {
        const int64_t *roots = ntt_roots[pi][invert] + off;
        for (int i = 0; i < NTT_N; i += len) {
            for (int j = 0; j < len / 2; j++) {
                int64_t u = a[i + j];
                int64_t v = mulmod_p(a[i + j + len / 2], roots[j], p, mu);
                int64_t x = u + v;
                if (x >= p) x -= p;
                int64_t y = u - v;
                if (y < 0) y += p;
                a[i + j] = x;
                a[i + j + len / 2] = y;
            }
        }
        off += len / 2;
    }
    if (invert)
        for (int i = 0; i < NTT_N; i++)
            a[i] = mulmod_p(a[i], ntt_inv_n[pi], p, mu);
}

void ntt_from_fe(const fe *polys, int count, NttPolys *out) {
    out->count = count;
    for (int pi = 0; pi < 3; pi++) {
        int64_t p = NTT_PRIMES[pi];
        out->v[pi] = malloc(sizeof(int64_t) * count * NTT_N);
        for (int i = 0; i < count; i++) {
            int64_t *a = out->v[pi] + i * NTT_N;
            for (int k = 0; k < D_RING; k++)
                a[k] = (int64_t)(polys[i * D_RING + k] % (uint64_t)p);
            for (int k = D_RING; k < NTT_N; k++) a[k] = 0;
            ntt256(a, pi, 0);
        }
    }
}

void ntt_from_small(const int64_t *polys, int count, NttPolys *out) {
    out->count = count;
    for (int pi = 0; pi < 3; pi++) {
        int64_t p = NTT_PRIMES[pi];
        out->v[pi] = malloc(sizeof(int64_t) * count * NTT_N);
        for (int i = 0; i < count; i++) {
            int64_t *a = out->v[pi] + i * NTT_N;
            for (int k = 0; k < D_RING; k++) {
                int64_t v = polys[i * D_RING + k] % p;
                a[k] = v < 0 ? v + p : v;
            }
            for (int k = D_RING; k < NTT_N; k++) a[k] = 0;
            ntt256(a, pi, 0);
        }
    }
}

void ntt_free(NttPolys *p) {
    for (int pi = 0; pi < 3; pi++) free(p->v[pi]);
}

/* Garner CRT of residues mod the 3 primes -> signed value mod Q.
 * Exact while |value| < p1*p2*p3/2 ~ 2.35e26, which covers every
 * convolution sum used here (worst ~1e23). */
static fe crt_mod_q(int64_t r1, int64_t r2, int64_t r3) {
    static int64_t inv12 = 0, inv123 = 0;
    int64_t p1 = NTT_PRIMES[0], p2 = NTT_PRIMES[1], p3 = NTT_PRIMES[2];
    if (!inv12) {
        inv12 = powmod_p(p1 % p2, p2 - 2, p2);
        inv123 = powmod_p((int64_t)((__int128)p1 * p2 % p3), p3 - 2, p3);
    }
    int64_t t1 = r1;
    int64_t t2 = (r2 - t1) % p2;
    if (t2 < 0) t2 += p2;
    t2 = (int64_t)((__int128)t2 * inv12 % p2);
    __int128 mid = (__int128)t1 + (__int128)p1 * t2;
    int64_t t3 = (int64_t)((r3 - mid % p3) % p3);
    if (t3 < 0) t3 += p3;
    t3 = (int64_t)((__int128)t3 * inv123 % p3);
    __int128 x = mid + (__int128)p1 * p2 * t3;
    __int128 prod = (__int128)p1 * p2 * p3;
    if (x > prod / 2) x -= prod;
    int64_t rem = (int64_t)(x % (int64_t)Q);
    return rem < 0 ? (fe)(rem + (int64_t)Q) : (fe)rem;
}

/* Inverse-transform per-prime rows (rows x 256 each), fold
 * negacyclically, CRT to fe rows. */
static void inv_crt(fe *out, int rows, int64_t *res[3]) {
    for (int pi = 0; pi < 3; pi++)
        for (int r = 0; r < rows; r++)
            ntt256(res[pi] + r * NTT_N, pi, 1);
    for (int r = 0; r < rows; r++) {
        for (int k = 0; k < D_RING; k++) {
            int64_t rr[3];
            for (int pi = 0; pi < 3; pi++) {
                int64_t p = NTT_PRIMES[pi];
                int64_t v = res[pi][r * NTT_N + k]
                          - res[pi][r * NTT_N + k + D_RING];
                rr[pi] = v < 0 ? v + p : v;
            }
            out[r * D_RING + k] = crt_mod_q(rr[0], rr[1], rr[2]);
        }
    }
}

void matvec_ntt(fe *out, const NttPolys *mat, int rows, int cols,
                const NttPolys *vec) {
    int64_t *res[3];
    for (int pi = 0; pi < 3; pi++) {
        int64_t p = NTT_PRIMES[pi];
        res[pi] = malloc(sizeof(int64_t) * rows * NTT_N);
        for (int r = 0; r < rows; r++) {
            unsigned __int128 acc[NTT_N] = {0};
            for (int c = 0; c < cols; c++) {
                const int64_t *a = mat->v[pi] + (r * cols + c) * NTT_N;
                const int64_t *b = vec->v[pi] + c * NTT_N;
                for (int k = 0; k < NTT_N; k++)
                    acc[k] += (unsigned __int128)a[k] * (uint64_t)b[k];
            }
            for (int k = 0; k < NTT_N; k++)
                res[pi][r * NTT_N + k] = (int64_t)(acc[k] % (uint64_t)p);
        }
    }
    inv_crt(out, rows, res);
    for (int pi = 0; pi < 3; pi++) free(res[pi]);
}

void dot_ntt(fe *out, const NttPolys *a, int cols, const NttPolys *vec) {
    matvec_ntt(out, a, 1, cols, vec);
}

void mul_ntt(fe *out, const NttPolys *a, int ai,
             const NttPolys *b, int bi) {
    int64_t *res[3];
    for (int pi = 0; pi < 3; pi++) {
        int64_t p = NTT_PRIMES[pi];
        uint64_t mu = (uint64_t)(((unsigned __int128)1 << 64) / (uint64_t)p);
        res[pi] = malloc(sizeof(int64_t) * NTT_N);
        const int64_t *av = a->v[pi] + ai * NTT_N;
        const int64_t *bv = b->v[pi] + bi * NTT_N;
        for (int k = 0; k < NTT_N; k++)
            res[pi][k] = mulmod_p(av[k], bv[k], p, mu);
    }
    inv_crt(out, 1, res);
    for (int pi = 0; pi < 3; pi++) free(res[pi]);
}
