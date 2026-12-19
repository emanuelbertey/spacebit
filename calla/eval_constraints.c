/* Linear evaluation constraints y, y_eta, G(zeta) for LNP22
 * (eval_constraints.py). The three equations live in F = F_{q^4};
 * each decomposes into 4 linear constraints over F_q (one per
 * component), N_CONSTRAINTS = 12 in total. m packs, as F_q
 * coefficients, masks (64 F elements) | eta (rows F) | g0 (F) |
 * gcoef (mu*DEG F), each F element as 4 consecutive coefficients.
 * A term alpha * w with alpha, w in F is bilinear over F_q:
 * component t gets sum over k + l = t of alpha_k w_l, minus
 * 2 * sum over k + l = t + 4 (X^4 = -2). A term alpha * limb
 * with the limb in F_q contributes alpha_t to component t. */
#include "calla.h"

#include <stdlib.h>
#include <string.h>

static fe4 *eq_array4(const fe4 *point, int plen, int *out_n) {
    int n = 1;
    fe4 *eq = malloc(sizeof(fe4));
    eq[0] = fe4_one();
    for (int i = plen - 1; i >= 0; i--) {   /* zeta[0] folds first */
        fe4 *next = malloc(sizeof(fe4) * 2 * n);
        fe4 one_m = fe4_sub(fe4_one(), point[i]);
        for (int k = 0; k < n; k++) {
            next[k] = fe4_mul(one_m, eq[k]);
            next[n + k] = fe4_mul(point[i], eq[k]);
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

/* alpha arrays for one F equation: 4 components x (m_w or n_m) polys */
typedef struct {
    fe *x_alpha[4];
    fe *m_alpha[4];
} EqAlpha;

static void eq_alpha_init(EqAlpha *e, int m_w, int n_m) {
    for (int t = 0; t < 4; t++) {
        e->x_alpha[t] = calloc(m_w * D_RING, sizeof(fe));
        e->m_alpha[t] = calloc(n_m * D_RING, sizeof(fe));
    }
}

/* term weight * limb, limb at flat x coefficient limb_idx */
static void add_x_term(EqAlpha *e, fe4 weight, int limb_idx) {
    for (int t = 0; t < 4; t++)
        e->x_alpha[t][limb_idx] =
            fe_add(e->x_alpha[t][limb_idx], weight.c[t]);
}

/* term alpha * w, w an F element at m coefficients offset..offset+3 */
static void add_m_term(EqAlpha *e, fe4 alpha, int offset) {
    for (int k = 0; k < 4; k++) {
        if (!alpha.c[k]) continue;
        for (int l = 0; l < 4; l++) {
            int t = k + l;
            fe coef = alpha.c[k];
            if (t >= 4) {
                t -= 4;
                coef = fe_neg(fe_mul(2, coef));
            }
            e->m_alpha[t][offset + l] =
                fe_add(e->m_alpha[t][offset + l], coef);
        }
    }
}

static void eq_alpha_finish(EqAlpha *e, int m_w, int n_m, fe4 target,
                            Constraint *out4) {
    for (int t = 0; t < 4; t++) {
        to_a(e->x_alpha[t], m_w);
        to_a(e->m_alpha[t], n_m);
        out4[t].a_x = e->x_alpha[t];
        out4[t].a_m = e->m_alpha[t];
        out4[t].target = target.c[t];
    }
}

void eval_constraints(int nu, int rows, int mu, int mu_p,
                      const fe4 *zeta, fe4 y, fe4 y_eta, fe4 g_val,
                      int n_m, Constraint out[N_CONSTRAINTS]) {
    int m_w = witness_polys(nu);
    int eq_n;
    fe4 *eq = eq_array4(zeta, mu, &eq_n);
    EqAlpha e;
    eq_alpha_init(&e, m_w, n_m);
    fe4 weight_sum = fe4_zero();

    /* limb order: amt | quotient | id | blind, one limb/coefficient,
     * x holds limb - DIGIT_CENTER (target adjusted below) */
    int limb_idx = 0;
    for (int i = 0; i < nu; i++) {
        int base = i * COLS;
        for (int j = 0; j < AMT_LIMBS + QUO_LIMBS + ID_LIMBS; j++,
             limb_idx++) {
            add_x_term(&e, eq[base + j], limb_idx);
            weight_sum = fe4_add(weight_sum, eq[base + j]);
        }
        limb_idx += BLIND_LIMBS;
    }
    int pos = nu * COLS;
    for (int i = 0; i < nu; i++) {
        int limb0 = i * LIMBS_PER_ENTRY + AMT_LIMBS + QUO_LIMBS
                  + ID_LIMBS;
        for (int t = 0; t < BLIND_LIMBS; t++, pos++) {
            add_x_term(&e, eq[pos], limb0 + t);
            weight_sum = fe4_add(weight_sum, eq[pos]);
        }
    }
    int mask_start = rows * COLS - (1 << KAPPA_MASK);
    for (int t = 0; t < (1 << KAPPA_MASK); t++)
        add_m_term(&e, eq[mask_start + t], t * 4);
    fe4 y_centered = fe4_sub(y, fe4_scale(weight_sum, DIGIT_CENTER));
    eq_alpha_finish(&e, m_w, n_m, y_centered, out);
    free(eq);

    int eta_offset = 4 * (1 << KAPPA_MASK);
    EqAlpha e_eta;
    eq_alpha_init(&e_eta, m_w, n_m);
    int eq_eta_n;
    fe4 *eq_eta = eq_array4(zeta, mu_p, &eq_eta_n);
    for (int row = 0; row < rows; row++)
        add_m_term(&e_eta, eq_eta[row], eta_offset + row * 4);
    free(eq_eta);
    eq_alpha_finish(&e_eta, m_w, n_m, y_eta, out + 4);

    int g_offset = 4 * ((1 << KAPPA_MASK) + rows);
    EqAlpha e_g;
    eq_alpha_init(&e_g, m_w, n_m);
    add_m_term(&e_g, fe4_one(), g_offset);
    for (int i = 0; i < mu; i++) {
        fe4 power = zeta[i];
        for (int j = 0; j < DEG; j++) {
            add_m_term(&e_g, power,
                       g_offset + 4 + (i * DEG + j) * 4);
            power = fe4_mul(power, zeta[i]);
        }
    }
    eq_alpha_finish(&e_g, m_w, n_m, g_val, out + 8);
}

void constraints_free(Constraint c[N_CONSTRAINTS]) {
    for (int i = 0; i < N_CONSTRAINTS; i++) {
        free(c[i].a_x);
        free(c[i].a_m);
    }
}
