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

void phi_arrays(const Params *p, const Layout *l, const fe *lam, fe *phi) {
    /* phi[alpha][pos] = folded table-sum function (Lemma 5.5). */
    memset(phi, 0, sizeof(fe) * BETA * l->N);
    fe *coeffs = malloc(sizeof(fe) * l->nu * TCOM_BITS);
    for (int i = 0; i < l->nu; i++) {
        fe *c = coeffs + i * TCOM_BITS;
        memset(c, 0, sizeof(fe) * TCOM_BITS);
        for (int h = 0; h < H_ROWS; h++) {
            fe lv = lam[i * H_ROWS + h];
            if (!lv) continue;
            const fe *row = p->V + h * TCOM_BITS;
            for (int b = 0; b < TCOM_BITS; b++)
                c[b] = fe_add(c[b], fe_mul(lv, row[b]));
        }
    }
    for (int pos = 0; pos < l->N; pos++) {
        int i = l->phi_entry[pos];
        if (i < 0) continue;
        int bit = l->phi_bit[pos];
        const fe *c = coeffs + i * TCOM_BITS;
        for (int alpha = 1; alpha < BETA; alpha++) {
            unsigned __int128 s = 0;
            for (int t = 0; t < ELL; t++)
                if ((alpha >> t) & 1) s += c[bit + t];
            phi[alpha * l->N + pos] = (fe)(s % Q);
        }
    }
    free(coeffs);
}

void fold_array(fe *arr, int n, fe zeta) {
    int half = n / 2;
    for (int i = 0; i < half; i++)
        arr[i] = fe_add(arr[i],
                        fe_mul(zeta, fe_sub(arr[i + half], arr[i])));
}

fe mle_eval(const fe *arr, int n, const fe *point, int plen) {
    fe *a = malloc(sizeof(fe) * n);
    memcpy(a, arr, sizeof(fe) * n);
    int cur = n;
    for (int i = 0; i < plen; i++) {
        fold_array(a, cur, point[i]);
        cur /= 2;
    }
    fe r = a[0];
    free(a);
    return r;
}

fe eq_eval(const fe *xi, const fe *point, int n) {
    fe acc = 1;
    for (int i = 0; i < n; i++) {
        fe term = fe_add(fe_mul(xi[i], point[i]),
                         fe_mul(fe_sub(1, xi[i]), fe_sub(1, point[i])));
        acc = fe_mul(acc, term);
    }
    return acc;
}

static const fe *inv_fact_table(void) {
    static fe table[BETA];
    static int ready = 0;
    if (!ready) {
        table[0] = 1;
        for (int k = 1; k < BETA; k++)
            table[k] = fe_mul(table[k - 1], fe_inv(k));
        ready = 1;
    }
    return table;
}

void lagrange_table(fe z, fe out[BETA]) {
    /* l_alpha(z) for alpha in [0, BETA), O(BETA) prefix/suffix. */
    z %= Q;
    if (z < BETA) {
        for (int a = 0; a < BETA; a++) out[a] = (a == (int)z) ? 1 : 0;
        return;
    }
    fe pre[BETA + 1], suf[BETA + 1];
    pre[0] = 1;
    for (int a = 0; a < BETA; a++)
        pre[a + 1] = fe_mul(pre[a], fe_sub(z, a));
    suf[BETA] = 1;
    for (int a = BETA - 1; a >= 0; a--)
        suf[a] = fe_mul(suf[a + 1], fe_sub(z, a));
    for (int a = 0; a < BETA; a++) {
        fe num = fe_mul(pre[a], suf[a + 1]);
        const fe *ift = inv_fact_table();
        fe den_inv = fe_mul(ift[a], ift[BETA - 1 - a]);
        if ((BETA - 1 - a) % 2) den_inv = fe_neg(den_inv);
        out[a] = fe_mul(num, den_inv);
    }
}

fe interp_eval(const fe *vals, int n, fe x) {
    /* Degree <= n-1 poly given by values at 0..n-1, evaluated at x. */
    if (x < (fe)n) return vals[x];
    fe total = 0;
    for (int i = 0; i < n; i++) {
        fe num = 1;
        int64_t den = 1;
        for (int j = 0; j < n; j++) {
            if (j == i) continue;
            num = fe_mul(num, fe_sub(x, j));
            den *= (i - j);
        }
        int64_t den_mod = den % (int64_t)Q;
        fe den_fe = den_mod >= 0 ? (fe)den_mod
                                 : (fe)(den_mod + (int64_t)Q);
        total = fe_add(total,
                       fe_mul(vals[i], fe_mul(num, fe_inv(den_fe))));
    }
    return total;
}
