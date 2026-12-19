/* Kyber768-style MLWE public-key encryption: q = 3329, d = 256,
 * rank k = 3, eta1 = 2, eta2 = 2, ciphertext compression
 * du = 10, dv = 4 (u 960 B, v 128 B; ML-KEM-768 parameters).
 * This file is only the raw PKE, deterministic in an explicit
 * coin stream; the FO transform that makes it a KEM with
 * implicit rejection lives in fo.c. The public matrix A comes
 * from a SHAKE256 stream (not the FIPS 203 NTT sampling, so
 * this is parameter-compatible, not wire-compatible). */
#include "calla.h"

#include <string.h>

#define ETA1 2
#define ETA2 2
#define DU 10
#define DV 4

static int32_t A_MAT[KEM_K][KEM_K][KEM_N];
static int a_ready = 0;

static void matrix_a(void) {
    if (a_ready) return;
    uint64_t vals[KEM_K * KEM_K * KEM_N];
    const char *tag = "CALLA-c kyber A";
    shake_ints((const uint8_t *)tag, strlen(tag),
               KEM_K * KEM_K * KEM_N, KEM_Q, vals);
    int idx = 0;
    for (int i = 0; i < KEM_K; i++)
        for (int j = 0; j < KEM_K; j++)
            for (int k = 0; k < KEM_N; k++)
                A_MAT[i][j][k] = (int32_t)vals[idx++];
    a_ready = 1;
}

static void mul_kem(int32_t out[KEM_N], const int32_t a[KEM_N],
                    const int32_t b[KEM_N]) {
    int64_t acc[KEM_N] = {0};
    for (int i = 0; i < KEM_N; i++) {
        if (!a[i]) continue;
        for (int j = 0; j < KEM_N; j++) {
            int k = i + j;
            int64_t p = (int64_t)a[i] * b[j];
            if (k < KEM_N) acc[k] += p;
            else acc[k - KEM_N] -= p;
        }
    }
    for (int k = 0; k < KEM_N; k++) {
        int64_t v = acc[k] % KEM_Q;
        out[k] = (int32_t)(v < 0 ? v + KEM_Q : v);
    }
}

static int32_t cbd(Rng *rng, int eta) {
    int a = 0, b = 0;
    for (int i = 0; i < eta; i++) a += rng_bit(rng);
    for (int i = 0; i < eta; i++) b += rng_bit(rng);
    return a - b;
}

void kem_keygen(Rng *rng, KemKey *key) {
    matrix_a();
    int32_t e[KEM_K][KEM_N];
    for (int i = 0; i < KEM_K; i++)
        for (int k = 0; k < KEM_N; k++) {
            key->sk[i][k] = cbd(rng, ETA1);
            e[i][k] = cbd(rng, ETA1);
        }
    for (int i = 0; i < KEM_K; i++) {
        int32_t acc[KEM_N] = {0};
        for (int j = 0; j < KEM_K; j++) {
            int32_t tmp[KEM_N];
            mul_kem(tmp, A_MAT[i][j], key->sk[j]);
            for (int k = 0; k < KEM_N; k++) acc[k] += tmp[k];
        }
        for (int k = 0; k < KEM_N; k++) {
            int32_t v = (acc[k] + e[i][k]) % KEM_Q;
            key->pk[i][k] = v < 0 ? v + KEM_Q : v;
        }
    }
}

size_t kem_pk_bytes(void) { return KEM_K * KEM_N * 12 / 8; }  /* 1152 */

static void pack_bits(const int32_t *vals, int count, int bits,
                      uint8_t *out) {
    memset(out, 0, (count * bits + 7) / 8);
    size_t bitpos = 0;
    for (int i = 0; i < count; i++) {
        uint32_t v = (uint32_t)vals[i];
        for (int b = 0; b < bits; b++) {
            if ((v >> b) & 1) out[(bitpos + b) / 8] |= 1 << ((bitpos + b) % 8);
        }
        bitpos += bits;
    }
}

void kem_pk_serialize(const KemKey *key, uint8_t *out) {
    pack_bits(&key->pk[0][0], KEM_K * KEM_N, 12, out);
}

static void unpack_bits(const uint8_t *data, int bits, int count,
                        int32_t *out) {
    size_t bitpos = 0;
    for (int i = 0; i < count; i++) {
        uint32_t v = 0;
        for (int b = 0; b < bits; b++)
            if ((data[(bitpos + b) / 8] >> ((bitpos + b) % 8)) & 1)
                v |= 1u << b;
        out[i] = (int32_t)v;
        bitpos += bits;
    }
}

static void compress(const int32_t *polys, int count, int d, uint8_t *out) {
    int32_t comp[KEM_K * KEM_N];
    for (int i = 0; i < count; i++) {
        int32_t v = polys[i] % KEM_Q;
        if (v < 0) v += KEM_Q;
        comp[i] = ((v * (1 << d) * 2 + KEM_Q) / (2 * KEM_Q)) % (1 << d);
    }
    pack_bits(comp, count, d, out);
}

static void decompress(const uint8_t *data, int d, int count,
                       int32_t *out) {
    unpack_bits(data, d, count, out);
    for (int i = 0; i < count; i++)
        out[i] = (out[i] * KEM_Q * 2 + (1 << d)) / (2 * (1 << d));
}

/* CBD sampling from a deterministic coin stream (FO coins):
 * eta bits minus eta bits per coefficient, LSB-first. Coins
 * needed: (r: k, e1: k, e2: 1) polys x 256 coeffs x 2*eta bits
 * = 7 x 256 x 4 = 7168 bits = KEM_COINS_BYTES (896). */
typedef struct { const uint8_t *coins; size_t bitpos; } CoinReader;

static int coin_bit(CoinReader *cr) {
    int bit = (cr->coins[cr->bitpos / 8] >> (cr->bitpos % 8)) & 1;
    cr->bitpos++;
    return bit;
}

static int32_t cbd_coins(CoinReader *cr, int eta) {
    int a = 0, b = 0;
    for (int i = 0; i < eta; i++) a += coin_bit(cr);
    for (int i = 0; i < eta; i++) b += coin_bit(cr);
    return a - b;
}

/* Encrypt a 32-byte message: out = u (960 B) | v (128 B).
 * Deterministic given (pk, msg, coins): FO re-encryption in
 * fo.c relies on exactly this. */
void kem_encrypt_coins(const KemKey *key, const uint8_t msg32[32],
                       const uint8_t coins[KEM_COINS_BYTES],
                       uint8_t *u_out, uint8_t *v_out) {
    matrix_a();
    CoinReader cr = { coins, 0 };
    int32_t r[KEM_K][KEM_N], e1[KEM_K][KEM_N], e2[KEM_N];
    for (int i = 0; i < KEM_K; i++)
        for (int k = 0; k < KEM_N; k++) {
            r[i][k] = cbd_coins(&cr, ETA1);
            e1[i][k] = cbd_coins(&cr, ETA2);
        }
    for (int k = 0; k < KEM_N; k++) e2[k] = cbd_coins(&cr, ETA2);
    int32_t u[KEM_K][KEM_N];
    for (int i = 0; i < KEM_K; i++) {
        int32_t acc[KEM_N] = {0};
        for (int j = 0; j < KEM_K; j++) {
            int32_t tmp[KEM_N];
            mul_kem(tmp, A_MAT[j][i], r[j]);
            for (int k = 0; k < KEM_N; k++) acc[k] += tmp[k];
        }
        for (int k = 0; k < KEM_N; k++) {
            int32_t v = (acc[k] + e1[i][k]) % KEM_Q;
            u[i][k] = v < 0 ? v + KEM_Q : v;
        }
    }
    int32_t vpoly[KEM_N] = {0};
    for (int i = 0; i < KEM_K; i++) {
        int32_t tmp[KEM_N];
        mul_kem(tmp, key->pk[i], r[i]);
        for (int k = 0; k < KEM_N; k++) vpoly[k] += tmp[k];
    }
    for (int k = 0; k < KEM_N; k++) {
        int bit = (msg32[k / 8] >> (k % 8)) & 1;
        int32_t v = (vpoly[k] + e2[k] + bit * ((KEM_Q + 1) / 2)) % KEM_Q;
        vpoly[k] = v < 0 ? v + KEM_Q : v;
    }
    compress(&u[0][0], KEM_K * KEM_N, DU, u_out);
    compress(vpoly, KEM_N, DV, v_out);
}

void kem_decrypt(const KemKey *key, const uint8_t *u_in,
                 const uint8_t *v_in, uint8_t msg32[32]) {
    int32_t u[KEM_K][KEM_N], vpoly[KEM_N];
    decompress(u_in, DU, KEM_K * KEM_N, &u[0][0]);
    decompress(v_in, DV, KEM_N, vpoly);
    int32_t acc[KEM_N] = {0};
    for (int i = 0; i < KEM_K; i++) {
        int32_t tmp[KEM_N];
        mul_kem(tmp, key->sk[i], u[i]);
        for (int k = 0; k < KEM_N; k++) acc[k] += tmp[k];
    }
    memset(msg32, 0, 32);
    for (int k = 0; k < KEM_N; k++) {
        int32_t w = (vpoly[k] - acc[k]) % KEM_Q;
        if (w < 0) w += KEM_Q;
        if (w > KEM_Q / 4 && w < 3 * KEM_Q / 4)
            msg32[k / 8] |= 1 << (k % 8);
    }
}
