/* ABDLOP commitment (Definition 2.1) and LNP22 public parameters
 * (abdlop.py). Matrices are derived from a SHAKE256 stream here;
 * the Python port uses numpy PCG64, so the public parameters are
 * not byte-identical between ports (same shapes and sigmas). */
#include "calla.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

int witness_polys(int nu) {
    int coeffs = nu * LIMBS_PER_ENTRY;
    return (coeffs + D_RING - 1) / D_RING;
}

/* Cached per (nu, n_m) like the Python port; entries live for the
 * process lifetime, so lnp_params_free is a no-op. */
static LNPParams cache[16];
static int cache_n = 0;

void setup_lnp(int nu, int n_m, LNPParams *par) {
    for (int i = 0; i < cache_n; i++) {
        if (cache[i].nu == nu && cache[i].n_m == n_m) {
            *par = cache[i];
            return;
        }
    }
    par->nu = nu;
    par->n_m = n_m;
    par->m_w = witness_polys(nu);
    int m_w = par->m_w;
    int counts[5] = {KAPPA * m_w * D_RING, KAPPA * R_RHO * D_RING,
                     n_m * R_RHO * D_RING, K_PADS * R_RHO * D_RING,
                     R_RHO * D_RING};
    int total = 0;
    for (int i = 0; i < 5; i++) total += counts[i];
    fe *all = malloc(sizeof(fe) * total);
    char tag[64];
    int taglen = snprintf(tag, sizeof tag,
                          "CALLA-c ABDLOP pp nu=%d nm=%d", nu, n_m);
    shake_ints((const uint8_t *)tag, taglen, total, Q, all);
    fe **dst[5] = {&par->A, &par->A_rho, &par->B, &par->B_p, &par->B_phi};
    int off = 0;
    for (int i = 0; i < 5; i++) {
        *dst[i] = malloc(sizeof(fe) * counts[i]);
        memcpy(*dst[i], all + off, sizeof(fe) * counts[i]);
        off += counts[i];
    }
    free(all);
    ntt_from_fe(par->A, KAPPA * m_w, &par->A_ntt);
    ntt_from_fe(par->A_rho, KAPPA * R_RHO, &par->A_rho_ntt);
    ntt_from_fe(par->B, n_m * R_RHO, &par->B_ntt);
    ntt_from_fe(par->B_p, K_PADS * R_RHO, &par->B_p_ntt);
    ntt_from_fe(par->B_phi, R_RHO, &par->B_phi_ntt);
    par->sigma = SIGMA_FACTOR * sqrt(m_w * D_RING * CX_VAR);
    par->sigma_rho = SIGMA_FACTOR
        * sqrt(254.0 * R_RHO * D_RING * RHO_STD * RHO_STD);
    if (cache_n < 16) cache[cache_n++] = *par;
}

void lnp_params_free(LNPParams *par) { (void)par; }  /* cached, see above */

void abd_commit(const LNPParams *par, const int64_t *x, const fe *m,
                const int64_t *rho, fe *t_a, fe *t_b) {
    fe tmp[KAPPA * D_RING];
    NttPolys x_ntt, rho_ntt;
    ntt_from_small(x, par->m_w, &x_ntt);
    ntt_from_small(rho, R_RHO, &rho_ntt);
    matvec_ntt(t_a, &par->A_ntt, KAPPA, par->m_w, &x_ntt);
    matvec_ntt(tmp, &par->A_rho_ntt, KAPPA, R_RHO, &rho_ntt);
    for (int i = 0; i < KAPPA * D_RING; i++)
        t_a[i] = fe_add(t_a[i], tmp[i]);
    matvec_ntt(t_b, &par->B_ntt, par->n_m, R_RHO, &rho_ntt);
    ntt_free(&x_ntt);
    ntt_free(&rho_ntt);
    for (int i = 0; i < par->n_m * D_RING; i++)
        t_b[i] = fe_add(t_b[i], m[i]);
}

/* Entropy-code small signed coefficients: zigzag, zlib per byte
 * plane, 4 plane lengths (uint32 LE) + planes. Same layout and
 * sizes as abdlop.py pack_small. */
size_t pack_small_len(const int64_t *vals, int count) {
    uint8_t *raw = malloc(4 * count);
    for (int i = 0; i < count; i++) {
        uint32_t zz = vals[i] >= 0 ? (uint32_t)(2 * vals[i])
                                   : (uint32_t)(-2 * vals[i] - 1);
        memcpy(raw + 4 * i, &zz, 4);
    }
    size_t total = 16;
    uint8_t *plane = malloc(count);
    uLongf bound = compressBound(count);
    uint8_t *comp = malloc(bound);
    for (int p = 0; p < 4; p++) {
        for (int i = 0; i < count; i++) plane[i] = raw[4 * i + p];
        uLongf clen = bound;
        compress2(comp, &clen, plane, count, 9);
        total += clen;
    }
    free(raw); free(plane); free(comp);
    return total;
}

size_t lnp_proof_size(const LNPProof *p, int m_w) {
    /* c packed base 5 over its first 65 coefficients, + 1 sign byte */
    uint32_t bignum[8] = {0};
    for (int i = 0; i < 65; i++) {
        uint64_t carry = (uint64_t)(p->c[i] + 2);
        for (int k = 0; k < 8; k++) {
            uint64_t cur = (uint64_t)bignum[k] * 5 + carry;
            bignum[k] = (uint32_t)cur;
            carry = cur >> 32;
        }
    }
    int bits = 0;
    for (int k = 7; k >= 0; k--) {
        if (bignum[k]) {
            bits = 32 * k + 32 - __builtin_clz(bignum[k]);
            break;
        }
    }
    return pack_field_len(K_PADS * D_RING)      /* t_p */
         + pack_field_len(K_PADS * D_RING)      /* p_hat */
         + pack_field_len(D_RING)               /* t_phi */
         + (bits + 7) / 8 + 1                   /* c + sign */
         + pack_small_len(p->z, m_w * D_RING)
         + pack_small_len(p->z_rho, R_RHO * D_RING);
}

void lnp_proof_free(LNPProof *p) {
    free(p->t_p);
    free(p->p_hat);
    free(p->z);
    free(p->z_rho);
}
