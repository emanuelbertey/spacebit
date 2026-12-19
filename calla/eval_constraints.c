/* Linear evaluation constraints y, y_eta, G(zeta) for LNP22
 * (eval_constraints.py). m packs masks (64) | eta (rows) | g0 |
 * gcoef (mu*DEG). */
#include "calla.h"

#include <stdlib.h>
#include <string.h>

static fe *eq_array(const fe *point, int plen, int *out_n) {
    int n = 1;
    fe *eq = malloc(sizeof(fe));
    eq[0] = 1;
    for (int i = plen - 1; i >= 0; i--) {   /* zeta[0] folds first */
        fe *next = malloc(sizeof(fe) * 2 * n);
        for (int k = 0; k < n; k++) {
            next[k] = fe_mul(fe_sub(1, point[i]), eq[k]);
            next[n + k] = fe_mul(point[i], eq[k]);
        }
        free(eq);
        eq = next;
        n *= 2;
    }
    *out_n = n;
    return eq;
}

static void to_a(fe *alpha, int cols) {
    /* a[:,0] = alpha[:,0]; a[:,k] = -alpha[:,d-k] for k >= 1 */
    for (int i = 0; i < cols; i++) {
        fe tmp[D_RING];
        fe *row = alpha + i * D_RING;
        tmp[0] = row[0];
        for (int k = 1; k < D_RING; k++) tmp[k] = fe_neg(row[D_RING - k]);
        memcpy(row, tmp, sizeof tmp);
    }
}

void eval_constraints(int nu, int rows, int mu, int mu_p, const fe *zeta,
                      fe y, fe y_eta, fe g_val, int n_m,
                      Constraint out[3]) {
    int m_w = witness_polys(nu);
    int eq_n;
    fe *eq = eq_array(zeta, mu, &eq_n);
    fe *x_alpha = calloc(m_w * D_RING, sizeof(fe));
    fe *m_alpha = calloc(n_m * D_RING, sizeof(fe));
    fe weight_sum = 0;

    /* limb order: amt | quotient | id | blind, one limb/coefficient,
     * x holds limb - DIGIT_CENTER (target adjusted below) */
    int limb_idx = 0;
    for (int i = 0; i < nu; i++) {
        int base = i * COLS;
        for (int j = 0; j < AMT_LIMBS + QUO_LIMBS + ID_LIMBS; j++, limb_idx++) {
            int poly = limb_idx / D_RING, coeff = limb_idx % D_RING;
            x_alpha[poly * D_RING + coeff] = fe_add(
                x_alpha[poly * D_RING + coeff], eq[base + j]);
            weight_sum = fe_add(weight_sum, eq[base + j]);
        }
        limb_idx += BLIND_LIMBS;
    }
    int pos = nu * COLS;
    for (int i = 0; i < nu; i++) {
        int limb0 = i * LIMBS_PER_ENTRY + AMT_LIMBS + QUO_LIMBS + ID_LIMBS;
        for (int t = 0; t < BLIND_LIMBS; t++, pos++) {
            int g = limb0 + t;
            int poly = g / D_RING, coeff = g % D_RING;
            x_alpha[poly * D_RING + coeff] = fe_add(
                x_alpha[poly * D_RING + coeff], eq[pos]);
            weight_sum = fe_add(weight_sum, eq[pos]);
        }
    }
    int mask_start = rows * COLS - (1 << KAPPA_MASK);
    for (int t = 0; t < (1 << KAPPA_MASK); t++)
        m_alpha[t] = fe_add(m_alpha[t], eq[mask_start + t]);
    fe y_centered = fe_sub(y, fe_mul(DIGIT_CENTER, weight_sum));
    to_a(x_alpha, m_w);
    to_a(m_alpha, n_m);
    out[0].a_x = x_alpha;
    out[0].a_m = m_alpha;
    out[0].target = y_centered;
    free(eq);

    fe *eta_alpha = calloc(n_m * D_RING, sizeof(fe));
    int eq_eta_n;
    fe *eq_eta = eq_array(zeta, mu_p, &eq_eta_n);
    for (int row = 0; row < rows; row++) {
        int idx = (1 << KAPPA_MASK) + row;
        eta_alpha[idx] = eq_eta[row];
    }
    free(eq_eta);
    to_a(eta_alpha, n_m);
    out[1].a_x = calloc(m_w * D_RING, sizeof(fe));
    out[1].a_m = eta_alpha;
    out[1].target = y_eta;

    fe *g_alpha = calloc(n_m * D_RING, sizeof(fe));
    int offset = (1 << KAPPA_MASK) + rows;
    g_alpha[offset] = 1;
    for (int i = 0; i < mu; i++)
        for (int j = 0; j < DEG; j++)
            g_alpha[offset + 1 + i * DEG + j] = fe_pow(zeta[i], j + 1);
    to_a(g_alpha, n_m);
    out[2].a_x = calloc(m_w * D_RING, sizeof(fe));
    out[2].a_m = g_alpha;
    out[2].target = g_val;
}

void constraints_free(Constraint c[3]) {
    for (int i = 0; i < 3; i++) {
        free(c[i].a_x);
        free(c[i].a_m);
    }
}
