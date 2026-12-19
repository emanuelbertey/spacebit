/* Extension field F = F_{q^4} = F_q[X]/(X^4 + 2), as in the paper
 * (Section 2: "Specifically, we use F := F_{q^4}"). X^4 + 2 is
 * irreducible over F_q for q = 2^34 + 1245 (checked: x^(q^4) = x
 * and gcd(x^(q^2) - x, X^4 + 2) = 1 mod X^4 + 2), so reduction is
 * X^4 = -2, X^5 = -2X, X^6 = -2X^2. All sum-check challenges
 * (gamma, tau, theta, lambda, xi, lambda_bal, lambda_inv, xi_inv,
 * epsilon, zeta) and the values they produce (eta, round
 * polynomials, y, y_eta, G(zeta), sigma_G, masks, G coefficients)
 * live in F; the witness limbs and the ABDLOP/LNP22 ring stay
 * over F_q. Soundness per query drops from ~(mu*DEG)/q ~ 2^-28
 * to ~(mu*DEG)/q^4, far below 2^-128. */
#include "calla.h"

#include <stdlib.h>
#include <string.h>

fe4 fe4_inv(fe4 a) {
    /* a^(q^4 - 2); the exponent has 137 bits (limbs below), it
     * does not fit in __int128 */
    uint64_t e[3] = {0x3061fa7f64c749cfULL, 0x4dd0008de8b67ULL, 0x100ULL};
    fe4 r = fe4_one();
    fe4 base = a;
    for (int i = 0; i < 137; i++) {
        if ((e[i / 64] >> (i % 64)) & 1) r = fe4_mul(r, base);
        base = fe4_mul(base, base);
    }
    return r;
}

fe4 fe4_pow_int(fe4 a, int e) {
    fe4 r = fe4_one();
    while (e > 0) {
        if (e & 1) r = fe4_mul(r, a);
        a = fe4_mul(a, a);
        e >>= 1;
    }
    return r;
}

void hash_to_fe4(const char *tag, const uint8_t *data, size_t datalen,
                 int count, fe4 *out) {
    hash_to_field(tag, data, datalen, count * 4, (fe *)out);
}

void pack_fe4_elems(const fe4 *vals, int count, Buf *out) {
    pack_field_elems((const fe *)vals, count * 4, out);
}

fe4 rng_fe4(Rng *r) {
    fe4 v;
    for (int k = 0; k < 4; k++) v.c[k] = rng_field(r);
    return v;
}

void fold_array4(fe4 *arr, int n, fe4 zeta) {
    int half = n / 2;
    for (int i = 0; i < half; i++)
        arr[i] = fe4_add(arr[i],
                         fe4_mul(zeta, fe4_sub(arr[i + half], arr[i])));
}

fe4 mle_eval4(const fe4 *arr, int n, const fe4 *point, int plen) {
    fe4 *a = malloc(sizeof(fe4) * n);
    memcpy(a, arr, sizeof(fe4) * n);
    int cur = n;
    for (int i = 0; i < plen; i++) {
        fold_array4(a, cur, point[i]);
        cur /= 2;
    }
    fe4 r = a[0];
    free(a);
    return r;
}

fe4 eq_eval4(const fe4 *xi, const fe4 *point, int n) {
    fe4 acc = fe4_one();
    for (int i = 0; i < n; i++) {
        fe4 term = fe4_add(fe4_mul(xi[i], point[i]),
                           fe4_mul(fe4_sub(fe4_one(), xi[i]),
                                   fe4_sub(fe4_one(), point[i])));
        acc = fe4_mul(acc, term);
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

void lagrange_table4(fe4 z, fe4 out[BETA]) {
    fe4 zt;
    lagrange_table4_zt(z, out, &zt);
}

void lagrange_table4_zt(fe4 z, fe4 out[BETA], fe4 *zt) {
    /* l_alpha(z) for alpha in [0, BETA), O(BETA) prefix/suffix. */
    fe4 pre[BETA + 1], suf[BETA + 1];
    pre[0] = fe4_one();
    for (int a = 0; a < BETA; a++)
        pre[a + 1] = fe4_mul(pre[a], fe4_sub(z, fe4_from_fe(a)));
    suf[BETA] = fe4_one();
    for (int a = BETA - 1; a >= 0; a--)
        suf[a] = fe4_mul(suf[a + 1], fe4_sub(z, fe4_from_fe(a)));
    *zt = pre[BETA];
    const fe *ift = inv_fact_table();
    for (int a = 0; a < BETA; a++) {
        fe den_inv = fe_mul(ift[a], ift[BETA - 1 - a]);
        if ((BETA - 1 - a) % 2) den_inv = fe_neg(den_inv);
        out[a] = fe4_scale(fe4_mul(pre[a], suf[a + 1]), den_inv);
    }
}

fe4 interp_eval4(const fe4 *vals, int n, fe4 x) {
    /* Degree <= n-1 poly given by values at 0..n-1, evaluated at x.
     * O(n) prefix/suffix products (x is in F, never a node 0..n-1
     * except with probability n/q^4; the formula is still exact
     * there only in the limit, so handle the embedded-node case). */
    if (x.c[1] == 0 && x.c[2] == 0 && x.c[3] == 0 && x.c[0] < (fe)n)
        return vals[x.c[0]];
    int d = n - 1;
    fe4 *pre = malloc(sizeof(fe4) * (n + 1));
    fe4 *suf = malloc(sizeof(fe4) * (n + 1));
    pre[0] = fe4_one();
    for (int i = 0; i < n; i++)
        pre[i + 1] = fe4_mul(pre[i], fe4_sub(x, fe4_from_fe(i)));
    suf[n] = fe4_one();
    for (int i = d; i >= 0; i--)
        suf[i] = fe4_mul(suf[i + 1], fe4_sub(x, fe4_from_fe(i)));
    fe inv_fact[DEG + 2];
    inv_fact[0] = 1;
    for (int i = 1; i <= d; i++)
        inv_fact[i] = fe_mul(inv_fact[i - 1], fe_inv(i));
    fe4 total = fe4_zero();
    for (int i = 0; i < n; i++) {
        fe w = fe_mul(inv_fact[i], inv_fact[d - i]);
        if ((d - i) % 2) w = fe_neg(w);
        total = fe4_add(total, fe4_scale(
            fe4_mul(vals[i], fe4_mul(pre[i], suf[i + 1])), w));
    }
    free(pre);
    free(suf);
    return total;
}

/* Lookup part of g: zt(z) = prod_a (z - a) and
 * S(z) = sum_a phi_a l_a(z), a in [0, BETA).
 * phi_alpha = sum_t bit_t(alpha) C_t with C_t = phi_{2^t}
 * (phi_0 = 0), so S(z) = sum_t C_t B_t(z) where B_t is the
 * degree < BETA interpolation of alpha -> bit_t(alpha).
 * Coefficients of zt and B_t over F_q are built once here;
 * evaluation shares the powers z^k: 16 fe4 muls + scales,
 * instead of prefix/suffix Lagrange at every call. */
static fe zt_coeff[BETA + 1];
static fe bit_coeff[ELL][BETA];
static int lookup_ready = 0;

static void lookup_init(void) {
    if (lookup_ready) return;
    /* zt coefficients: expand prod_a (X - a) */
    fe poly[BETA + 1] = {0};
    poly[0] = 1;
    int deg = 0;
    for (int a = 0; a < BETA; a++) {
        fe next[BETA + 1] = {0};
        for (int k = 0; k <= deg; k++) {
            next[k] = fe_sub(next[k], fe_mul(a, poly[k]));
            next[k + 1] = fe_add(next[k + 1], poly[k]);
        }
        deg++;
        memcpy(poly, next, sizeof poly);
    }
    memcpy(zt_coeff, poly, sizeof zt_coeff);
    /* B_t coefficients: sum of Lagrange basis polys over a with
     * bit_t(a) = 1 */
    for (int t = 0; t < ELL; t++) {
        fe acc[BETA] = {0};
        for (int a = 0; a < BETA; a++) {
            if (!((a >> t) & 1)) continue;
            fe basis[BETA] = {0};
            basis[0] = 1;
            int d = 0;
            fe den = 1;
            for (int b = 0; b < BETA; b++) {
                if (b == a) continue;
                den = fe_mul(den, fe_sub(a, b));
                fe next[BETA] = {0};
                for (int k = 0; k <= d; k++) {
                    next[k] = fe_sub(next[k], fe_mul(b, basis[k]));
                    if (k + 1 < BETA)
                        next[k + 1] = fe_add(next[k + 1], basis[k]);
                }
                d++;
                memcpy(basis, next, sizeof basis);
            }
            fe den_inv = fe_inv(den);
            for (int k = 0; k < BETA; k++)
                acc[k] = fe_add(acc[k], fe_mul(basis[k], den_inv));
        }
        memcpy(bit_coeff[t], acc, sizeof acc);
    }
    lookup_ready = 1;
}

fe4 lookup_part(fe4 z, const fe4 *phi_vals, fe4 *zt_out) {
    lookup_init();
    fe4 powers[BETA + 1];
    powers[0] = fe4_one();
    for (int k = 1; k <= BETA; k++)
        powers[k] = fe4_mul(powers[k - 1], z);
    fe4 zt = fe4_zero();
    for (int k = 0; k <= BETA; k++)
        if (zt_coeff[k])
            zt = fe4_add(zt, fe4_scale(powers[k], zt_coeff[k]));
    *zt_out = zt;
    fe4 s = fe4_zero();
    for (int t = 0; t < ELL; t++) {
        fe4 bt = fe4_zero();
        for (int k = 0; k < BETA; k++)
            if (bit_coeff[t][k])
                bt = fe4_add(bt, fe4_scale(powers[k], bit_coeff[t][k]));
        s = fe4_add(s, fe4_mul(phi_vals[1 << t], bt));
    }
    return s;
}
