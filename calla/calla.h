/* CALLA in C: port of ../calla_py (same protocol and parameters).
 * q = 2^34 + 1245, d = 128, 64-bit amounts, limb base beta = 16
 * (ell = 4), h = 55 TCom rows, m = 6 blinders. ABDLOP/LNP22
 * parameters as chosen in the Python port (kappa = 8, r = 11,
 * k = 4 pads, rho std 3, sigma factor 0.85, exact bimodal
 * rejection). MLWE hiding estimates ~128 classical / ~116 quantum
 * bits (core-SVP model, see ../calla-bits-estimacion.md). All
 * sum-check challenges live in F = F_{q^4} = F_q[X]/(X^4 + 2) as
 * in the paper (ext.c), so the sum-check soundness error per
 * query is ~(mu*DEG + mu + 2)/q^4, far below 2^-128; the weak
 * link is then the MLWE hiding estimate above.
 */
#ifndef CALLA_H
#define CALLA_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define Q 17179870429ULL          /* 2^34 + 1245 */
#define D_RING 128
#define L_BITS 64
#define ELL 4
#define BETA 16
#define H_ROWS 55
#define M_BLIND 6
#define KAPPA_MASK 6              /* masks 2^6 = 64 (common.py KAPPA) */
#define DEG (BETA + 2)            /* sum-check round degree bound */
#define AMT_LIMBS (L_BITS / ELL)              /* 16 */
#define QUO_LIMBS (AMT_LIMBS - 1)             /* 15 */
#define ID_LIMBS (256 / ELL)                  /* 64 */
#define BLIND_LIMBS (M_BLIND * D_RING / ELL)  /* 192 */
#define COLS 128
#define MU_PP 7                   /* log2(COLS) */
#define TCOM_BITS (64 + 256 + M_BLIND * D_RING)   /* 1088 */
#define LIMBS_PER_ENTRY (AMT_LIMBS + QUO_LIMBS + ID_LIMBS + BLIND_LIMBS)
#define DIGIT_CENTER (BETA / 2)

/* ABDLOP / LNP22 (abdlop.py) */
#define KAPPA 8
#define R_RHO 11
#define K_PADS 4
#define RHO_STD 3.0
#define SIGMA_FACTOR 0.85
#define CX_VAR (254.0 * 21.5 * 1.8)

typedef uint64_t fe;              /* element of Z_Q, in [0, Q) */

/* ---- field arithmetic (fast reduction: 2^34 = -1245 mod Q) ---- */
static inline fe fe_add(fe a, fe b) {
    fe s = a + b;
    return s >= Q ? s - Q : s;
}
static inline fe fe_sub(fe a, fe b) {
    return a >= b ? a - b : a + Q - b;
}
static inline fe fe_neg(fe a) { return a ? Q - a : 0; }
static inline fe fe_mul(fe a, fe b) {
    unsigned __int128 p = (unsigned __int128)a * b;   /* < 2^68 */
    uint64_t hi = (uint64_t)(p >> 34);               /* < 2^34 */
    uint64_t lo = (uint64_t)p & ((1ULL << 34) - 1);
    int64_t r = (int64_t)lo - (int64_t)(1245ULL * hi);
    if (r >= 0) return (fe)r;                         /* r < 2^34 < Q */
    uint64_t t = (uint64_t)(-r);
    int64_t r2 = (int64_t)(1245ULL * (t >> 34))
               - (int64_t)(t & ((1ULL << 34) - 1));
    return r2 >= 0 ? (fe)r2 : (fe)(r2 + (int64_t)Q);
}
fe fe_pow(fe a, uint64_t e);
static inline fe fe_inv(fe a) { return fe_pow(a, Q - 2); }

/* ---- extension field F = F_{q^4} = F_q[X]/(X^4 + 2) (ext.c) ---- */
typedef struct { fe c[4]; } fe4;
static inline fe4 fe4_zero(void) { fe4 v = {{0, 0, 0, 0}}; return v; }
static inline fe4 fe4_one(void) { fe4 v = {{1, 0, 0, 0}}; return v; }
static inline fe4 fe4_from_fe(fe a) { fe4 v = {{a, 0, 0, 0}}; return v; }
static inline bool fe4_is_zero(fe4 a) {
    return !a.c[0] && !a.c[1] && !a.c[2] && !a.c[3];
}
static inline bool fe4_eq(fe4 a, fe4 b) {
    return a.c[0] == b.c[0] && a.c[1] == b.c[1]
        && a.c[2] == b.c[2] && a.c[3] == b.c[3];
}
static inline fe4 fe4_add(fe4 a, fe4 b) {
    fe4 v;
    for (int k = 0; k < 4; k++) v.c[k] = fe_add(a.c[k], b.c[k]);
    return v;
}
static inline fe4 fe4_sub(fe4 a, fe4 b) {
    fe4 v;
    for (int k = 0; k < 4; k++) v.c[k] = fe_sub(a.c[k], b.c[k]);
    return v;
}
static inline fe4 fe4_neg(fe4 a) {
    fe4 v;
    for (int k = 0; k < 4; k++) v.c[k] = fe_neg(a.c[k]);
    return v;
}
static inline fe4 fe4_scale(fe4 a, fe s) {
    fe4 v;
    for (int k = 0; k < 4; k++) v.c[k] = fe_mul(a.c[k], s);
    return v;
}
/* Reduce x < 2^71 mod Q: 2^34 = -1245, 2^68 = 1245^2 (mod Q). */
static inline fe fe_reduce128(unsigned __int128 x) {
    uint64_t a = (uint64_t)x & ((1ULL << 34) - 1);
    uint64_t b = (uint64_t)(x >> 34) & ((1ULL << 34) - 1);
    uint64_t c = (uint64_t)(x >> 68);
    int64_t r = (int64_t)a - (int64_t)(1245ULL * b)
              + (int64_t)(1550025ULL * c);
    if (r >= 0) {
        int64_t r2 = (int64_t)(r & ((1LL << 34) - 1))
                   - 1245LL * (r >> 34);
        return r2 >= 0 ? (fe)r2 : (fe)(r2 + (int64_t)Q);
    }
    uint64_t t = (uint64_t)(-r);
    int64_t r2 = 1245LL * (int64_t)(t >> 34)
               - (int64_t)(t & ((1ULL << 34) - 1));
    return r2 >= 0 ? (fe)r2 : (fe)(r2 + (int64_t)Q);
}
static inline fe fe_reduce128s(__int128 x) {
    return x >= 0 ? fe_reduce128((unsigned __int128)x)
                  : fe_neg(fe_reduce128((unsigned __int128)(-x)));
}
static inline fe4 fe4_mul(fe4 a, fe4 b) {
    unsigned __int128 t[7] = {0};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            t[i + j] += (unsigned __int128)a.c[i] * b.c[j];
    fe4 v;   /* X^4 = -2, X^5 = -2X, X^6 = -2X^2 */
    v.c[0] = fe_reduce128s((__int128)t[0] - 2 * (__int128)t[4]);
    v.c[1] = fe_reduce128s((__int128)t[1] - 2 * (__int128)t[5]);
    v.c[2] = fe_reduce128s((__int128)t[2] - 2 * (__int128)t[6]);
    v.c[3] = fe_reduce128(t[3]);
    return v;
}
/* a * s for small s (round-polynomial evaluation points 0..DEG) */
static inline fe fe_mul_small(fe a, uint64_t s) {
    uint64_t p = a * s;                    /* a < 2^35, s <= DEG */
    int64_t r = (int64_t)(p & ((1ULL << 34) - 1))
              - 1245LL * (int64_t)(p >> 34);
    return r >= 0 ? (fe)r : (fe)(r + (int64_t)Q);
}
static inline fe4 fe4_scale_small(fe4 a, uint64_t s) {
    fe4 v;
    for (int k = 0; k < 4; k++) v.c[k] = fe_mul_small(a.c[k], s);
    return v;
}
fe4 fe4_inv(fe4 a);
fe4 fe4_pow_int(fe4 a, int e);

/* ---- byte buffer ---- */
typedef struct { uint8_t *data; size_t len, cap; } Buf;
void buf_init(Buf *b);
void buf_free(Buf *b);
void buf_append(Buf *b, const void *data, size_t n);
void buf_append_buf(Buf *b, const Buf *src);

/* ---- SHAKE256 + deterministic field streams (common.py) ---- */
void shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);
/* Uniform elements of Z_mod by rejection, same stream as Python. */
void shake_ints(const uint8_t *tag, size_t taglen, int count,
                uint64_t mod, uint64_t *out);
void hash_to_field(const char *tag, const uint8_t *data, size_t datalen,
                   int count, fe *out);
void hash_to_fe4(const char *tag, const uint8_t *data, size_t datalen,
                 int count, fe4 *out);
void pack_fe4_elems(const fe4 *vals, int count, Buf *out);

/* ---- packing Z_Q elements in base Q, groups of 8 ---- */
size_t pack_field_len(int count);
void pack_field_elems(const fe *vals, int count, Buf *out);

/* ---- RNG (splitmix64; tests seed it, production would seed from OS) ---- */
typedef struct { uint64_t state; double spare; int has_spare; } Rng;
void rng_seed(Rng *r, uint64_t seed);
uint64_t rng_next(Rng *r);
fe rng_field(Rng *r);                       /* uniform in [0, Q) */
uint64_t rng_below(Rng *r, uint64_t n);     /* uniform in [0, n) */
int rng_bit(Rng *r);
double rng_double(Rng *r);                  /* uniform in [0, 1) */
double rng_gauss(Rng *r);                   /* standard normal */
void rng_bytes(Rng *r, uint8_t *out, size_t n);
fe4 rng_fe4(Rng *r);                /* uniform in F_{q^4} */

/* ---- entries and TCom (entries.py) ---- */
typedef struct {
    int sigma;                    /* 0 input, 1 output */
    uint64_t amount;
    uint64_t asset[4];            /* 256-bit id, little-endian limbs */
    uint8_t blinder[M_BLIND * D_RING];   /* bits */
    uint8_t quotient[QUO_LIMBS];         /* limbs in [0, BETA) */
} Entry;

typedef struct { fe *V; } Params;        /* H_ROWS x TCOM_BITS */
void params_setup(Params *p);            /* seed "CALLA-py V v1" */
void params_free(Params *p);
void entry_amt_limbs(const Entry *e, uint8_t out[AMT_LIMBS]);
void entry_id_limbs(const Entry *e, uint8_t out[ID_LIMBS]);
void entry_blind_limbs(const Entry *e, uint8_t out[BLIND_LIMBS]);
void tcom(const Params *p, const Entry *e, fe out[H_ROWS]);
int compute_quotients(Entry *entries, int nu);   /* 0 ok, -1 unbalanced */

/* ---- layout (layout.py) ---- */
typedef struct {
    int nu, rows, mu_p, mu, N, mask_start;
    fe *z;                        /* N witness limbs (masks filled later) */
    int *phi_entry;               /* per position: entry or -1 */
    int *phi_bit;                 /* per position: tcom bit base */
} Layout;
void layout_init(Layout *l, const Entry *entries, int nu);
void layout_free(Layout *l);
void layout_shape(int nu, int *rows, int *mu_p, int *mu);
void phi_arrays(const Params *p, const Layout *l, const fe4 *lam,
                fe4 *phi /* BETA x N */);
fe4 mle_eval4(const fe4 *arr, int n, const fe4 *point, int plen);
fe4 eq_eval4(const fe4 *xi, const fe4 *point, int n);
void lagrange_table4(fe4 z, fe4 out[BETA]);
void lagrange_table4_zt(fe4 z, fe4 out[BETA], fe4 *zt);
fe4 lookup_part(fe4 z, const fe4 *phi_vals, fe4 *zt_out);
fe4 interp_eval4(const fe4 *vals, int n, fe4 x);
void fold_array4(fe4 *arr, int n, fe4 zeta); /* in place, first n/2 valid */

/* ---- sum-check (sumcheck.py) ---- */
typedef struct {
    int mu, mu_p, rows;
    fe4 gamma, lam_bal, lam_inv;
    fe4 *xi;                      /* mu */
    fe4 *xi_inv;                  /* mu_p */
    fe4 *eta;                     /* rows */
    fe *sgn, *ent;                /* rows, public F_q vectors */
    fe4 *ev, *fp;                 /* COLS */
} ScCtx;
fe4 g_value(const ScCtx *ctx, fe4 zval, const fe4 *phi_vals, fe4 eta_val,
            fe4 sgn_val, fe4 ent_val, fe4 ev_val, fe4 fp_val, fe4 eq_xi,
            fe4 sel, fe4 eq_inv, fe4 sel_prime, fe4 eq0_col);
void sumcheck_prove(const fe4 *z, int N, const fe4 *phi, const ScCtx *ctx,
                    fe4 g0, const fe4 *gcoef /* mu x DEG */, fe4 epsilon,
                    const Buf *transcript0, fe4 sigma_g,
                    fe4 *rounds /* mu x (DEG+1) */, fe4 *zeta /* mu */);

/* ---- ring R_Q = Z_Q[X]/(X^128+1) (ring.py, naive exact) ---- */
void poly_mul_uniform(fe *out, const fe *a, const fe *b);
/* a uniform mod Q, b small signed (|b| <= 2^20 is safe). */
void poly_mul_small(fe *out, const fe *a, const int64_t *b);
/* a, b both small signed: exact result, no mod. */
void poly_mul_small_small(int64_t *out, const int64_t *a, const int64_t *b);
void matvec_small(fe *out, const fe *mat, int rows, int cols,
                  const int64_t *vec);
void matvec_uniform(fe *out, const fe *mat, int rows, int cols,
                    const fe *vec);
void dot_small(fe *out, const fe *a, int cols, const int64_t *vec);
void dot_uniform(fe *out, const fe *a, int cols, const fe *vec);
void scalar_mul_polys_small(fe *out, const int64_t *c, const fe *polys,
                            int cols);
void scalar_mul_mod_array(fe *out, fe coef, const fe *arr, int n);
/* 3-prime NTT (256 points) + CRT, exact like ring.py. Used for
 * large matvec/dot products; naive forms above stay for scalars. */
typedef struct { int count; int64_t *v[3]; } NttPolys;
void ntt_from_fe(const fe *polys, int count, NttPolys *out);
void ntt_from_small(const int64_t *polys, int count, NttPolys *out);
void ntt_free(NttPolys *p);
void matvec_ntt(fe *out, const NttPolys *mat, int rows, int cols,
                const NttPolys *vec);
void dot_ntt(fe *out, const NttPolys *a, int cols, const NttPolys *vec);
void mul_ntt(fe *out, const NttPolys *a, int ai,
             const NttPolys *b, int bi);

void poly_add(fe *out, const fe *a, const fe *b);
void poly_sub(fe *out, const fe *a, const fe *b);
void poly_neg(fe *out, const fe *a);

/* ---- ABDLOP (abdlop.py) ---- */
typedef struct {
    int nu, m_w, n_m;
    double sigma, sigma_rho;
    fe *A;                        /* KAPPA x m_w x d */
    fe *A_rho;                    /* KAPPA x R_RHO x d */
    fe *B;                        /* n_m x R_RHO x d */
    fe *B_p;                      /* K_PADS x R_RHO x d */
    fe *B_phi;                    /* R_RHO x d */
    NttPolys A_ntt, A_rho_ntt, B_ntt, B_p_ntt, B_phi_ntt;
} LNPParams;
int witness_polys(int nu);
void setup_lnp(int nu, int n_m, LNPParams *par);
void lnp_params_free(LNPParams *par);
void abd_commit(const LNPParams *par, const int64_t *x, const fe *m,
                const int64_t *rho, fe *t_a, fe *t_b);
size_t pack_small_len(const int64_t *vals, int count);  /* zigzag+zlib */

typedef struct {
    fe *t_p;                      /* K_PADS x d */
    fe *p_hat;                    /* K_PADS x d */
    fe t_phi[D_RING];
    int64_t c[D_RING];            /* in {-2..2}, c* = c */
    int sign;                     /* bimodal sign */
    int64_t *z;                   /* m_w x d */
    int64_t *z_rho;              /* R_RHO x d */
    int attempts;
} LNPProof;
size_t lnp_proof_size(const LNPProof *p, int m_w);
void lnp_proof_free(LNPProof *p);

/* ---- evaluation constraints (eval_constraints.py) ---- */
typedef struct { fe *a_x, *a_m; fe target; } Constraint;
/* The 3 evaluation equations over F_{q^4} (y, y_eta, G(zeta))
 * decompose into 4 F_q linear constraints each. */
#define N_CONSTRAINTS 12
void eval_constraints(int nu, int rows, int mu, int mu_p, const fe4 *zeta,
                      fe4 y, fe4 y_eta, fe4 g_val, int n_m,
                      Constraint out[N_CONSTRAINTS]);
void constraints_free(Constraint c[N_CONSTRAINTS]);

/* ---- LNP22 (lnp22.py) ---- */
int lnp_prove(const LNPParams *par, const int64_t *x, const fe *m,
              const int64_t *rho, const fe *t_a, const fe *t_b,
              const Constraint *constraints, int n_constraints,
              const Buf *statement, Rng *rng, LNPProof *out);
bool lnp_verify(const LNPParams *par, const fe *t_a, const fe *t_b,
                const Constraint *constraints, int n_constraints,
                const Buf *statement, const LNPProof *proof);

/* ---- nucleus (nucleus.py, full proof) ---- */
typedef struct {
    int nu, mu, mu_p, rows, n_m, m_w;
    fe *commitments;              /* nu x H_ROWS */
    fe4 sigma_g;
    fe4 *rounds;                  /* mu x (DEG+1), values in F_{q^4} */
    fe4 y, y_eta, g_val;
    fe *t_a;                      /* KAPPA x d */
    fe *t_b;                      /* n_m x d */
    LNPProof lnp;
} Proof;
int prove_full(const Params *params, Entry *entries, int nu, Rng *rng,
               Proof *out);
bool verify_full(const Params *params, const int *sigmas, int nu,
                 const Proof *proof);
size_t proof_size(const Proof *p);
void proof_free(Proof *p);

/* ---- Kyber768-style MLWE seal with FO transform (kem.c, fo.c,
 * recipient.c): q = 3329, k = 3, eta1 = eta2 = 2, du = 10,
 * dv = 4 (ML-KEM-768 parameter set). ---- */
#define KEM_Q 3329
#define KEM_N 256
#define KEM_K 3
#define KEM_U_BYTES (KEM_K * KEM_N * 10 / 8)   /* 960 */
#define KEM_V_BYTES (KEM_N * 4 / 8)            /* 128 */
#define KEM_CT_BYTES (KEM_U_BYTES + KEM_V_BYTES)  /* 1088 */
/* Two seal variants, both Kyber768 parameters + FO; they differ
 * only in where the public matrix A comes from. A is public in
 * both. KEM_FIXED_A: one shared A from a fixed label, pk has no
 * seed (1152 B) -- our variant, not the standard.
 * KEM_STANDARD_RHO: per-key seed rho (32 B) carried in the pk
 * (1184 B, like ML-KEM-768), A derived from rho. */
typedef enum { KEM_FIXED_A = 0, KEM_STANDARD_RHO = 1 } KemVariant;
typedef struct {
    KemVariant variant;
    uint8_t rho[32];              /* only for KEM_STANDARD_RHO */
    int32_t pk[KEM_K][KEM_N];
    int32_t sk[KEM_K][KEM_N];
} KemKey;
void kem_keygen_variant(Rng *rng, KemKey *key, KemVariant variant);
void kem_keygen(Rng *rng, KemKey *key);   /* KEM_FIXED_A */
size_t kem_pk_bytes(void);        /* fixed-A pk: 1152 at 12 bits/coeff */
size_t kem_pk_bytes_of(const KemKey *key);  /* 1152 or 1184 with rho */
void kem_pk_serialize(const KemKey *key, uint8_t *out);
/* Raw PKE (kem.c): deterministic in the explicit coin stream.
 * Only fo.c should call these; the seal goes through FO. */
#define KEM_COINS_BYTES 896       /* CBD bits for r, e1, e2 */
void kem_encrypt_coins(const KemKey *key, const uint8_t msg32[32],
                       const uint8_t coins[KEM_COINS_BYTES],
                       uint8_t *u_out, uint8_t *v_out);
void kem_decrypt(const KemKey *key, const uint8_t *u_in,
                 const uint8_t *v_in, uint8_t msg32[32]);
/* FO transform (fo.c): coins = SHAKE256(secret | H(pk)); opening
 * decrypts, re-encrypts and compares, with implicit rejection
 * (pseudorandom secret from the private key + ciphertext). */
void kem_fo_seal_secret(const KemKey *recipient,
                        const uint8_t secret[32],
                        uint8_t ct[KEM_CT_BYTES]);
void kem_fo_open_secret(const KemKey *key,
                        const uint8_t ct[KEM_CT_BYTES],
                        uint8_t secret[32]);
/* Seal entry opening to pk; entry blinder must derive from seed. */
#define SEAL_BYTES (KEM_CT_BYTES + 92)   /* 1088 + payload 92 = 1180 */
void seal_output(const KemKey *recipient, const Entry *entry,
                 const uint8_t seed[32], Rng *rng, uint8_t out[SEAL_BYTES]);
/* Returns true and fills amount/asset/seed if the output is ours. */
bool open_output(const KemKey *key, const uint8_t sealed[SEAL_BYTES],
                 const Params *params, const fe commitment[H_ROWS],
                 uint64_t *amount, uint64_t asset[4], uint8_t seed[32]);
void blinder_bits_from_seed(const uint8_t seed[32],
                            uint8_t out[M_BLIND * D_RING]);

#endif
