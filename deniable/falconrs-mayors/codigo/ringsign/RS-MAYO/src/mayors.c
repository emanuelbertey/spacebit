// SPDX-License-Identifier: Apache-2.0

#include <mem.h>
#include <mayo.h>
#include <rng.h>
#include <aes_ctr.h>
#include <bitsliced_arithmetic.h>
#include <simple_arithmetic.h>
#include <fips202.h>
#include <stdlib.h>
#include <string.h>
#include <stdalign.h>
#ifdef ENABLE_CT_TESTING
#include <valgrind/memcheck.h>
#endif

#define PK_PRF AES_128_CTR
#define TICTOC
#include <debug_bench_tools.h>

static void decode(const unsigned char *m, unsigned char *mdec, int mdeclen) {
    int i;
    for (i = 0; i < mdeclen / 2; ++i) {
        *mdec++ = m[i] & 0xf;
        *mdec++ = m[i] >> 4;
    }

    if (mdeclen % 2 == 1) {
        *mdec++ = m[i] & 0x0f;
    }
}

static void encode(const unsigned char *m, unsigned char *menc, int mlen) {
    int i;
    for (i = 0; i < mlen / 2; ++i, m += 2) {
        menc[i] = (*m) | (*(m + 1) << 4);
    }

    if (mlen % 2 == 1) {
        menc[i] = (*m);
    }
}

static void reduce_y_mod_fX(unsigned char *y, int m, int k,
                            const unsigned char *ftail) {
    for (int i = m + k * (k + 1) / 2 - 2; i >= m; i--) {
        for (int j = 0; j < F_TAIL_LEN; j++) {
            y[i - m + j] ^= mul_f(y[i], ftail[j]);
        }
        y[i] = 0;
    }
}

static void reduce_A_mod_fX(unsigned char *A, int m, int k, int A_cols,
                            const unsigned char *ftail) {
    for (int i = m + k * (k + 1) / 2 - 2; i >= m; i--) {
        for (int kk = 0; kk < A_cols - 1; kk++) {
            for (int j = 0; j < F_TAIL_LEN; j++) {
                A[(i - m + j) * A_cols + kk] ^= mul_f(A[i * A_cols + kk], ftail[j]);
            }
            A[i * A_cols + kk] = 0;
        }
    }
}

#define MAYO_POSITION_IN_UPPER_TRIAGONAL_MATRIX(i, j, size)                    \
  (i * size + j - (i * (i + 1) / 2))

// Public API for the MAYO RS scheme:
// mayo_sign corresponds to signature generation
// mayo_open corresponds to verification of signature


int mayo_rs_sign(const mayo_params_t *p, unsigned char *sm,
              unsigned long long *smlen, const unsigned char *m,
              unsigned long long mlen, const unsigned char *csk, const unsigned char *cpkpeer, const unsigned char signerid) {
    int ret = MAYO_OK;
    unsigned char tenc[M_BYTES_MAX], t[M_MAX]; // no secret data
    unsigned char uenc[NK_BYTES_MAX], u[N_MAX*K_MAX]; // no secret data
    unsigned char peery[2 * M_MAX] = {0};     // no secret data
    unsigned char y[2 * M_MAX] = {
        0
    }; // 2*m entries to allow for lazy reduction mod f(X) // no secret data
    unsigned char saltseed[SALT_BYTES_MAX+RS_SEED_BYTES_MAX]; // not secret data
    unsigned char V[K_MAX * V_BYTES_MAX + R_BYTES_MAX],
             Vdec[N_MINUS_O_MAX * K_MAX];              // secret data
    unsigned char M[M_MAX * O_MAX * K_MAX] = {0}; // secret data
    unsigned char A[2 * M_MAX * (K_MAX * O_MAX + 1)] = {
        0
    }; // make room for 2m rows to allow for lazy reduction mod f(X) //
    // secret data
    unsigned char x[K_MAX * N_MAX];     // not secret data
    unsigned char r[K_MAX * O_MAX + 1] = { 0 }; // secret data
    unsigned char s[K_MAX * N_MAX];     // not secret data
    const unsigned char *seed_sk;
    unsigned char O[(N_MINUS_O_MAX)*O_MAX]; // secret data
    alignas(32) sk_t sk;                    // secret data

    unsigned char Ox[N_MINUS_O_MAX];        // secret data
    // unsigned char Mdigest[DIGEST_BYTES];
    unsigned char tmp[DIGEST_BYTES_MAX + SALT_BYTES_MAX + SK_SEED_BYTES_MAX + 1];
    unsigned char *ctrbyte;
    unsigned char *vi;
    unsigned char *Mi, *Mj;

    const int param_m = PARAM_m(p);
    const int param_n = PARAM_n(p);
    const int param_v = PARAM_v(p);
    const int param_o = PARAM_o(p);
    const int param_k = PARAM_k(p);
    const int param_m_bytes = PARAM_m_bytes(p);
    const int param_nk_bytes = PARAM_nk_bytes(p);
    const int param_v_bytes = PARAM_v_bytes(p);
    const int param_r_bytes = PARAM_r_bytes(p);
    const int param_P1_bytes = PARAM_P1_bytes(p);
    const int param_P2_bytes = PARAM_P2_bytes(p);
    const int param_rs_sig_bytes = PARAM_rs_sig_bytes(p);
    const int param_A_cols = PARAM_A_cols(p);
    const int param_digest_bytes = PARAM_digest_bytes(p);
    const int param_sk_seed_bytes = PARAM_sk_seed_bytes(p);
    const int param_salt_bytes = PARAM_salt_bytes(p);
    const int param_rs_seed_bytes = PARAM_rs_seed_bytes(p);
    const int param_cpk_bytes = PARAM_cpk_bytes(p);
#ifdef TARGET_BIG_ENDIAN
    const int param_P3_bytes = PARAM_P3_bytes(p);
#endif
    const int m_legs = param_m / 32;

    const int ctx_size = 3 * param_digest_bytes + param_m_bytes + 1;

    ret = mayo_expand_sk(p, csk, &sk);
    if (ret != MAYO_OK) {
        goto err;
    }

    seed_sk = csk;
    decode(sk.o, O, (param_n - param_o) * param_o);

    uint32_t *bitsliced_P1 = sk.p;
    uint32_t *bitsliced_L = sk.p + (param_P1_bytes/4);
    uint32_t bitsliced_M[K_MAX * O_MAX * M_MAX / 8] = {0};

#ifdef TARGET_BIG_ENDIAN
    for (int i = 0; i < param_P1_bytes / 4; ++i) {
        bitsliced_P1[i] = BSWAP32(bitsliced_P1[i]);
    }
    for (int i = 0; i < param_P2_bytes / 4; ++i) {
        bitsliced_L[i] = BSWAP32(bitsliced_L[i]);
    }
#endif

    // Decode peer public key
    alignas(64) uint32_t pk[EPK_BYTES_MAX / 4];
    ret = mayo_expand_pk(p, cpkpeer, (unsigned char *)pk);
    if (ret != MAYO_OK) {
        return MAYO_ERR;
    }

    uint32_t *peer_bitsliced_P1 = pk;
    uint32_t *peer_bitsliced_P2 = pk + (param_P1_bytes / 4);
    uint32_t *peer_bitsliced_P3 = peer_bitsliced_P2 + (param_P2_bytes / 4);

#ifdef TARGET_BIG_ENDIAN
    for (int i = 0; i < param_P1_bytes / 4; ++i) {
        peer_bitsliced_P1[i] = BSWAP32(peer_bitsliced_P1[i]);
    }
    for (int i = 0; i < param_P2_bytes / 4; ++i) {
        peer_bitsliced_P2[i] = BSWAP32(peer_bitsliced_P2[i]);
    }
    for (int i = 0; i < param_P3_bytes / 4; ++i) {
        peer_bitsliced_P3[i] = BSWAP32(peer_bitsliced_P3[i]);
    }
#endif

    // hash message
    shake256(tmp, param_digest_bytes, m, mlen);

    // choose the randomizer
    if (randombytes(tmp + param_digest_bytes, param_salt_bytes) != MAYO_OK) {
        ret = MAYO_ERR;
        goto err;
    }

    // hashing to salt
    memcpy(tmp + param_digest_bytes + param_salt_bytes, seed_sk,
           param_sk_seed_bytes);
    shake256(saltseed, param_salt_bytes, tmp,
             param_digest_bytes + param_salt_bytes + param_sk_seed_bytes);

#ifdef ENABLE_CT_TESTING
    VALGRIND_MAKE_MEM_DEFINED(salt, SALT_BYTES_MAX); // Salt is not secret
#endif

    ctrbyte = tmp + param_digest_bytes + param_salt_bytes + param_sk_seed_bytes;

    // Compute target t
    *ctrbyte = 0;
    memcpy(tmp + param_digest_bytes, saltseed, param_salt_bytes);

    shake256(tenc, param_m_bytes, tmp, param_digest_bytes + param_salt_bytes + param_sk_seed_bytes);
    decode(tenc, t, param_m); // may not be necessary

    // Compute c_peer
    unsigned char ctx[2 * DIGEST_BYTES_MAX + DIGEST_BYTES_MAX + M_BYTES_MAX + 1] = {0};

    unsigned char digest_cpkpeer[DIGEST_BYTES_MAX];
    shake256(digest_cpkpeer, param_digest_bytes, cpkpeer, param_cpk_bytes);

    if (signerid == 1) {
        memcpy(ctx, digest_cpkpeer, param_digest_bytes);
        memcpy(ctx + param_digest_bytes, sk.h_pk, param_digest_bytes);
    } else {
        memcpy(ctx, sk.h_pk, param_digest_bytes);
        memcpy(ctx + param_digest_bytes, digest_cpkpeer, param_digest_bytes);
    }
    memcpy(ctx + 2 * param_digest_bytes, tmp, param_digest_bytes); // message digest
    memcpy(ctx + 3 * param_digest_bytes, tenc, param_m_bytes);

    *(ctx + 3 * param_digest_bytes + param_m_bytes) = 1 - signerid;

    unsigned char cenc[M_BYTES_MAX];
    unsigned char c[M_MAX];
    if (signerid == 1) {
        shake256(saltseed + param_salt_bytes, param_rs_seed_bytes, ctx, ctx_size);
        shake256(cenc, param_m_bytes, saltseed, param_salt_bytes + param_rs_seed_bytes);
    } else {
        shake256(cenc, param_m_bytes, ctx, ctx_size);
    }
    decode(cenc, c, param_m);

    // sample pre-image u for other party, and compute P_peer(u)
    *ctrbyte = 1;
    shake256(uenc, param_nk_bytes, tmp, param_digest_bytes + param_salt_bytes + param_sk_seed_bytes + 1);
    decode(uenc, u, param_n * param_k); // may not be necessary

    // compute S * P * S = S* (P*S)
    alignas(32) uint32_t bitsliced_SPS[K_MAX * K_MAX * M_MAX / 8] = {0};
    bitsliced_m_calculate_PS_SPS(peer_bitsliced_P1, peer_bitsliced_P2, peer_bitsliced_P3, u, param_m,
                                 param_v, param_o, param_k, bitsliced_SPS);

    // compute SPS_upper
    alignas(32) uint32_t bitsliced_SPS_upper[K_MAX * (K_MAX + 1) * M_MAX / 16];
    bitsliced_m_upper(m_legs, bitsliced_SPS, bitsliced_SPS_upper, param_k);

    int l = 0;
    for (int i = 0; i < param_k; i++)
    {
        for (int j = param_k - 1; j >= i; j--)
        {
            int pos = MAYO_POSITION_IN_UPPER_TRIAGONAL_MATRIX(i, j, param_k);
            // unbitslice SPS_upper and add to y, shifted "down" by l positions
            unsigned char temp_y[M_MAX];
            unbitslice_m_vec(m_legs, bitsliced_SPS_upper + pos * m_legs * 4, temp_y);
            for (int k = 0; k < param_m; k++)
            {
                peery[l + k] ^= temp_y[k];
            }
            l++;
        }
    }

    reduce_y_mod_fX(peery, param_m, param_k, PARAM_f_tail(p));

    // Compute c for the signer
    mat_add(c, peery, c, param_m, 1);
    encode(c, cenc, param_m);

    memcpy(ctx + 3 * param_digest_bytes, cenc, param_m_bytes);
    *(ctx + 3 * param_digest_bytes + param_m_bytes) = signerid;

    if (signerid == 1) {
        shake256(cenc, param_m_bytes, ctx, ctx_size);
    } else {
        shake256(saltseed + param_salt_bytes, param_rs_seed_bytes, ctx, ctx_size);
        shake256(cenc, param_m_bytes, saltseed, param_salt_bytes + param_rs_seed_bytes);
    }
    decode(cenc, c, param_m);

    // final pre-image
    mat_add(t, c, t, param_m, 1); // addition is same as substraction in GF(16)

    for (int ctr = 2; ctr <= 255; ++ctr)
    {
        *ctrbyte = (unsigned char)ctr;

        shake256(V, param_k * param_v_bytes + param_r_bytes, tmp,
                 param_digest_bytes + param_salt_bytes + param_sk_seed_bytes + 1);

        // decode the v_i vectors
        for (int i = 0; i <= param_k - 1; ++i) {
            decode(V + i * param_v_bytes, Vdec + i * (param_n - param_o),
                   param_n - param_o);
        }

        // compute all the v_i^T * L matrices.
        mul_add_mat_x_bitsliced_m_mat(param_m / 32, Vdec, bitsliced_L, bitsliced_M,
                                      param_k, param_n - param_o, param_o);

        // move the Mi from bitsliced to "standard" representation
        for (int i = 0; i < param_k; i++) {
            Mi = M + i * param_m * param_o;
            // unbitslice Mi one column at a time
            unsigned char temp_Mi_col[M_MAX];
            for (int j = 0; j < param_o; j++) {
                unbitslice_m_vec(param_m / 32,
                                 bitsliced_M + (param_m / 8) * (i * param_o + j),
                                 temp_Mi_col);
                for (int k = 0; k < param_m; k++) {
                    *(Mi + k * param_o + j) = temp_Mi_col[k];
                }
            }
        }

        memset(A, 0, 2 * param_m * param_A_cols);
        memcpy(y, t, param_m);

        // compute all the v_i^t * P^(1) * v_j
        alignas (32) uint32_t bitsliced_Pv[N_MINUS_O_MAX * K_MAX * M_MAX / 8] = {0};
        alignas (32) uint32_t bitsliced_vPv[K_MAX * K_MAX * M_MAX / 8] = {0};
        P1_times_Vt(p, bitsliced_P1, Vdec, bitsliced_Pv);
        mul_add_mat_x_bitsliced_m_mat(param_m / 32, Vdec, bitsliced_Pv,
                                      bitsliced_vPv, param_k, param_n - param_o,
                                      param_k);

        alignas (32) uint32_t bitsliced_vPv_upper[K_MAX * (K_MAX + 1) / 2 * M_MAX / 8];
        bitsliced_m_upper(param_m / 32, bitsliced_vPv, bitsliced_vPv_upper,
                          param_k);

        int l = 0;
        for (int i = 0; i <= param_k - 1; ++i) {
            for (int j = param_k - 1; j >= i; --j) {
                int pos = MAYO_POSITION_IN_UPPER_TRIAGONAL_MATRIX(i, j, param_k);
                // unbitslice the vPV and subtract from to y, shifted "down" by l
                // positions
                unsigned char temp_y[M_MAX];
                unbitslice_m_vec(param_m / 32,
                                 bitsliced_vPv_upper + pos * (param_m / 8), temp_y);
                for (int k = 0; k < param_m; k++) {
                    y[l + k] ^= temp_y[k];
                }

                // add the M_i and M_j to A, shifted "down" by l positions
                Mj = M + j * param_m * param_o;
                for (int rr = 0; rr < param_m; rr++) {
                    for (int c = 0; c < param_o; c++) {
                        A[(rr + l) * param_A_cols + i * param_o + c] ^= Mj[rr * param_o + c];
                    }
                }

                if (i != j) {
                    Mi = M + i * param_m * param_o;
                    for (int rr = 0; rr < param_m; rr++) {
                        for (int c = 0; c < param_o; c++) {
                            A[(rr + l) * param_A_cols + j * param_o + c] ^=
                                Mi[rr * param_o + c];
                        }
                    }
                }
                l++;
            }
        }

        // reduce y and A mod f(X)
        reduce_y_mod_fX(y, param_m, param_k, PARAM_f_tail(p));
        reduce_A_mod_fX(A, param_m, param_k, param_A_cols, PARAM_f_tail(p));

        decode(V + param_k * param_v_bytes, r,
               param_k *
               param_o);
        if (sample_solution(p, A, y, r, x, param_k, param_o, param_m, param_A_cols)) {
            break;
        } else {
            memset(bitsliced_M, 0, param_k * param_o * param_m / 8 * sizeof(uint32_t));
        }
    }

    // s is already 0
    for (int i = 0; i <= param_k - 1; ++i) {
        vi = Vdec + i * (param_n - param_o);
        mat_mul(O, x + i * param_o, Ox, param_o, param_n - param_o, 1);
        mat_add(vi, Ox, s + i * param_n, param_n - param_o, 1);
        memcpy(s + i * param_n + (param_n - param_o), x + i * param_o, param_o);
    }

    if (signerid == 0) {
        encode(s, sm, param_n * param_k);
        memcpy(sm + param_nk_bytes, uenc, param_nk_bytes);
    } else {
        memcpy(sm, uenc, param_nk_bytes);
        encode(s, sm + param_nk_bytes, param_n * param_k);
    }

    memcpy(sm + param_rs_sig_bytes - param_salt_bytes - param_rs_seed_bytes, saltseed, param_salt_bytes + param_rs_seed_bytes);
    memmove(sm + param_rs_sig_bytes, m,
            mlen); // assert: smlen == param_k * param_n + mlen
    *smlen = param_rs_sig_bytes + mlen;

err:
    mayo_secure_clear(V, K_MAX * V_BYTES_MAX + R_BYTES_MAX);
    mayo_secure_clear(Vdec, N_MINUS_O_MAX * K_MAX);
    mayo_secure_clear(M, M_MAX * O_MAX * K_MAX);
    mayo_secure_clear(A, 2 * M_MAX * (K_MAX * O_MAX + 1));
    mayo_secure_clear(r, K_MAX * O_MAX + 1);
    mayo_secure_clear(O, (N_MINUS_O_MAX)*O_MAX);
    mayo_secure_clear(&sk, sizeof(sk_t));
    mayo_secure_clear(Ox, N_MINUS_O_MAX);
    mayo_secure_clear(tmp,
                      DIGEST_BYTES_MAX + SALT_BYTES_MAX + SK_SEED_BYTES_MAX + 1);
    return ret;
}

int mayo_rs_open(const mayo_params_t *p, unsigned char *m,
              unsigned long long *mlen, const unsigned char *sm,
              unsigned long long smlen, const unsigned char *pk1, const unsigned char *pk2) {
    const int param_rs_sig_bytes = PARAM_rs_sig_bytes(p);
    if (smlen < (unsigned long long)param_rs_sig_bytes) {
        return MAYO_ERR;
    }
    int result = mayo_rs_verify(p, sm + param_rs_sig_bytes, smlen - param_rs_sig_bytes, sm,
                             pk1, pk2);

    if (result == MAYO_OK) {
        *mlen = smlen - param_rs_sig_bytes;
        memmove(m, sm + param_rs_sig_bytes, *mlen);
    }

    return result;
}

int mayo_rs_verify(const mayo_params_t *p, const unsigned char *m,
                unsigned long long mlen, const unsigned char *sig,
                const unsigned char *cpk1, const unsigned char *cpk2) {

    // unsigned char tEnc[M_BYTES_MAX];
    // unsigned char t[M_MAX];
    unsigned char y[2 * M_MAX] = {0}; // extra space for reduction mod f(X)
    unsigned char saltseed[SALT_BYTES_MAX + RS_SEED_BYTES_MAX];
    unsigned char s[K_MAX * N_MAX];
    alignas(64) uint32_t pk1[EPK_BYTES_MAX / 4], pk2[EPK_BYTES_MAX / 4];
    unsigned char tmp[DIGEST_BYTES_MAX];

    unsigned char cenc[M_BYTES_MAX], c[M_MAX]; 

    const int param_m = PARAM_m(p);
    const int param_n = PARAM_n(p);
    const int param_v = PARAM_v(p);
    const int param_o = PARAM_o(p);
    const int param_k = PARAM_k(p);
    const int param_m_bytes = PARAM_m_bytes(p);
    const int param_nk_bytes = PARAM_nk_bytes(p);
    const int param_P1_bytes = PARAM_P1_bytes(p);
    const int param_P2_bytes = PARAM_P2_bytes(p);
#ifdef TARGET_BIG_ENDIAN
    const int param_P3_bytes = PARAM_P3_bytes(p);
#endif
    const int param_rs_sig_bytes = PARAM_rs_sig_bytes(p);
    const int param_digest_bytes = PARAM_digest_bytes(p);
    const int param_salt_bytes = PARAM_salt_bytes(p);
    const int param_rs_seed_bytes = PARAM_rs_seed_bytes(p);
    const int param_cpk_bytes = PARAM_cpk_bytes(p);
    const int m_legs = param_m / 32;

    const int ctx_size = 3 * param_digest_bytes + param_m_bytes + 1;

    int ret = mayo_expand_pk(p, cpk1, (unsigned char *)pk1);
    if (ret != MAYO_OK) {
        return MAYO_ERR;
    }

    ret = mayo_expand_pk(p, cpk2, (unsigned char *)pk2);
    if (ret != MAYO_OK) {
        return MAYO_ERR;
    }

    uint32_t *u1_bitsliced_P1 = pk1;
    uint32_t *u1_bitsliced_P2 = pk1 + (param_P1_bytes / 4);
    uint32_t *u1_bitsliced_P3 = u1_bitsliced_P2 + (param_P2_bytes / 4);

#ifdef TARGET_BIG_ENDIAN
    for (int i = 0; i < param_P1_bytes / 4; ++i) {
        u1_bitsliced_P1[i] = BSWAP32(u1_bitsliced_P1[i]);
    }
    for (int i = 0; i < param_P2_bytes / 4; ++i) {
        u1_bitsliced_P2[i] = BSWAP32(u1_bitsliced_P2[i]);
    }
    for (int i = 0; i < param_P3_bytes / 4; ++i) {
        u1_bitsliced_P3[i] = BSWAP32(u1_bitsliced_P3[i]);
    }
#endif

    uint32_t *u2_bitsliced_P1 = pk2;
    uint32_t *u2_bitsliced_P2 = pk2 + (param_P1_bytes / 4);
    uint32_t *u2_bitsliced_P3 = u2_bitsliced_P2 + (param_P2_bytes / 4);

#ifdef TARGET_BIG_ENDIAN
    for (int i = 0; i < param_P1_bytes / 4; ++i) {
        u2_bitsliced_P1[i] = BSWAP32(u2_bitsliced_P1[i]);
    }
    for (int i = 0; i < param_P2_bytes / 4; ++i) {
        u2_bitsliced_P2[i] = BSWAP32(u2_bitsliced_P2[i]);
    }
    for (int i = 0; i < param_P3_bytes / 4; ++i) {
        u2_bitsliced_P3[i] = BSWAP32(u2_bitsliced_P3[i]);
    }
#endif

    memcpy(saltseed, sig + (param_rs_sig_bytes - param_salt_bytes - param_rs_seed_bytes), param_salt_bytes + param_rs_seed_bytes);

    // hash m
    shake256(tmp, param_digest_bytes, m, mlen);

    // Compute context
    unsigned char ctx[2 * DIGEST_BYTES_MAX + DIGEST_BYTES_MAX + M_BYTES_MAX + 1];

    shake256(ctx, param_digest_bytes, cpk1, 16 + 1);
    shake256(ctx + param_digest_bytes, param_digest_bytes, cpk2, param_cpk_bytes);

    memcpy(ctx + 2 * param_digest_bytes, tmp, param_digest_bytes); // message digest

    // compute c_0
    shake256(cenc, param_m_bytes, saltseed, param_salt_bytes + param_rs_seed_bytes);
    decode(cenc, c, param_m);

    // first contribution

    // decode s
    decode(sig, s, param_k * param_n);

    // compute S * P * S = S* (P*S)
    alignas (32) uint32_t bitsliced_SPS[K_MAX * K_MAX * M_MAX / 8] = {0};
    bitsliced_m_calculate_PS_SPS(u1_bitsliced_P1, u1_bitsliced_P2, u1_bitsliced_P3, s, param_m,
                                 param_v, param_o, param_k, bitsliced_SPS);

    // compute SPS_upper
    alignas (32) uint32_t bitsliced_SPS_upper[K_MAX * (K_MAX + 1) * M_MAX / 16];
    bitsliced_m_upper(m_legs, bitsliced_SPS, bitsliced_SPS_upper, param_k);

    int l = 0;
    for (int i = 0; i < param_k; i++) {
        for (int j = param_k - 1; j >= i; j--) {
            int pos = MAYO_POSITION_IN_UPPER_TRIAGONAL_MATRIX(i, j, param_k);
            // unbitslice SPS_upper and add to y, shifted "down" by l positions
            unsigned char temp_y[M_MAX];
            unbitslice_m_vec(m_legs, bitsliced_SPS_upper + pos * m_legs * 4, temp_y);
            for (int k = 0; k < param_m; k++) {
                y[l + k] ^= temp_y[k];
            }
            l++;
        }
    }

    reduce_y_mod_fX(y, param_m, param_k, PARAM_f_tail(p));

    // c = c + P(u_0)
    mat_add(c, y, c, param_m, 1);
    encode(c, cenc, param_m);

    memcpy(ctx + 3 * param_digest_bytes, cenc, param_m_bytes);

    *(ctx + 3 * param_digest_bytes + param_m_bytes) = 1;

    shake256(cenc, param_m_bytes, ctx, ctx_size);
    decode(cenc, c, param_m);

    // decode s
    decode(sig + param_nk_bytes, s, param_k * param_n);

    // compute S * P * S = S* (P*S)
    bitsliced_m_calculate_PS_SPS(u2_bitsliced_P1, u2_bitsliced_P2, u2_bitsliced_P3, s, param_m,
                             param_v, param_o, param_k, bitsliced_SPS);

    // compute SPS_upper
    bitsliced_m_upper(m_legs, bitsliced_SPS, bitsliced_SPS_upper, param_k);

    l = 0;
    for (int i = 0; i < param_k; i++) {
        for (int j = param_k - 1; j >= i; j--) {
            int pos = MAYO_POSITION_IN_UPPER_TRIAGONAL_MATRIX(i, j, param_k);
            // unbitslice SPS_upper and add to y, shifted "down" by l positions
            unsigned char temp_y[M_MAX];
            unbitslice_m_vec(m_legs, bitsliced_SPS_upper + pos * m_legs * 4, temp_y);
            for (int k = 0; k < param_m; k++) {
                y[l + k] ^= temp_y[k];
            }
            l++;
        }
    }

    reduce_y_mod_fX(y, param_m, param_k, PARAM_f_tail(p));

    // c = c + P(u_1)
    mat_add(c, y, c, param_m, 1);
    encode(c, cenc, param_m);

    memcpy(ctx + 3 * param_digest_bytes, cenc, param_m_bytes);

    *(ctx + 3 * param_digest_bytes + param_m_bytes) = 0;

    unsigned char newseed[RS_SEED_BYTES_MAX];
    shake256(newseed, param_rs_seed_bytes, ctx, ctx_size);

    if (memcmp(saltseed + param_salt_bytes, newseed, param_rs_seed_bytes) == 0)
    {
        // printf("rs sign ok\n");
        return MAYO_OK; // good signature
    }
    // printf("rs sign not ok\n");
    return MAYO_ERR; // bad signature
}
