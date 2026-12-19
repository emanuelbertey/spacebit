/* Witness layout in the sum-check hypercube, MLE helpers (layout.py). */
#include "calla.h"

#include <stdlib.h>
#include <string.h>

void layout_shape(int nu, int *rows, int *mu_p, int *mu) {
    int blind_rows = (nu * BLIND_LIMBS + COLS - 1) / COLS;
    int rows_needed = nu + blind_rows + 1;   /* + reserved row */
    int mp = 1;
    while ((1 << mp) < rows_needed) mp++;
    *mu_p = mp;
    *rows = 1 << mp;
    *mu = mp + MU_PP;
}

void layout_init(Layout *l, const Entry *entries, int nu) {
    l->nu = nu;
    layout_shape(nu, &l->rows, &l->mu_p, &l->mu);
    l->N = l->rows * COLS;
    l->z = calloc(l->N, sizeof(fe));
    l->phi_entry = malloc(sizeof(int) * l->N);
    l->phi_bit = malloc(sizeof(int) * l->N);
    for (int i = 0; i < l->N; i++) l->phi_entry[i] = -1;
    for (int i = 0; i < nu; i++) {
        int base = i * COLS;
        uint8_t amt[AMT_LIMBS], ids[ID_LIMBS];
        entry_amt_limbs(&entries[i], amt);
        entry_id_limbs(&entries[i], ids);
        for (int j = 0; j < AMT_LIMBS; j++) {
            l->z[base + j] = amt[j];
            l->phi_entry[base + j] = i;
            l->phi_bit[base + j] = ELL * j;
        }
        for (int j = 0; j < QUO_LIMBS; j++)
            l->z[base + AMT_LIMBS + j] = entries[i].quotient[j];
        for (int j = 0; j < ID_LIMBS; j++) {
            int c = AMT_LIMBS + QUO_LIMBS + j;
            l->z[base + c] = ids[j];
            l->phi_entry[base + c] = i;
            l->phi_bit[base + c] = 64 + ELL * j;
        }
    }
    int pos = nu * COLS;
    for (int i = 0; i < nu; i++) {
        uint8_t blind[BLIND_LIMBS];
        entry_blind_limbs(&entries[i], blind);
        for (int j = 0; j < BLIND_LIMBS; j++) {
            l->z[pos] = blind[j];
            l->phi_entry[pos] = i;
            l->phi_bit[pos] = 320 + ELL * j;
            pos++;
        }
    }
    l->mask_start = l->N - (1 << KAPPA_MASK);
}
void layout_free(Layout *l) {
    free(l->z);
    free(l->phi_entry);
    free(l->phi_bit);
}

void phi_arrays(const Params *p, const Layout *l, const fe4 *lam,
                fe4 *phi) {
    /* phi[alpha][pos] = folded table-sum function (Lemma 5.5);
     * lam challenges are in F_{q^4}, V entries in F_q. */
    memset(phi, 0, sizeof(fe4) * BETA * l->N);
    fe4 *coeffs = malloc(sizeof(fe4) * l->nu * TCOM_BITS);
    for (int i = 0; i < l->nu; i++) {
        fe4 *c = coeffs + i * TCOM_BITS;
        memset(c, 0, sizeof(fe4) * TCOM_BITS);
        for (int h = 0; h < H_ROWS; h++) {
            fe4 lv = lam[i * H_ROWS + h];
            if (fe4_is_zero(lv)) continue;
            const fe *row = p->V + h * TCOM_BITS;
            for (int b = 0; b < TCOM_BITS; b++)
                if (row[b])
                    c[b] = fe4_add(c[b], fe4_scale(lv, row[b]));
        }
    }
    for (int pos = 0; pos < l->N; pos++) {
        int i = l->phi_entry[pos];
        if (i < 0) continue;
        int bit = l->phi_bit[pos];
        const fe4 *c = coeffs + i * TCOM_BITS;
        for (int alpha = 1; alpha < BETA; alpha++) {
            fe4 sum = fe4_zero();
            for (int t = 0; t < ELL; t++)
                if ((alpha >> t) & 1) sum = fe4_add(sum, c[bit + t]);
            phi[alpha * l->N + pos] = sum;
        }
    }
    free(coeffs);
}
