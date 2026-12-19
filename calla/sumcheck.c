/* Sum-check prover for the lookup/balance polynomial (sumcheck.py,
 * Lemma 5.5/5.10). Round polynomials as values at 0..DEG. */
#include "calla.h"

#include <stdlib.h>
#include <string.h>

fe g_value(const ScCtx *ctx, fe zval, const fe *phi_vals, fe eta_val,
           fe sgn_val, fe ent_val, fe ev_val, fe fp_val, fe eq_xi,
           fe sel, fe eq_inv, fe sel_prime, fe eq0_col) {
    fe zt = 1;
    for (int a = 0; a < BETA; a++) zt = fe_mul(zt, fe_sub(zval, a));
    fe lag[BETA];
    lagrange_table(zval, lag);
    fe q_part = fe_mul(fe_mul(eq_xi, sel), zt);
    for (int a = 0; a < BETA; a++)
        q_part = fe_add(q_part, fe_mul(phi_vals[a], lag[a]));
    fe p_bal = fe_mul(fe_mul(fe_mul(sgn_val, eta_val), ev_val), zval);
    fe inner = fe_sub(fe_mul(eta_val,
                             fe_sub(fe_mul(ctx->gamma, eq0_col),
                                    fe_mul(fp_val, zval))),
                      fe_mul(ent_val, eq0_col));
    fe p_inv = fe_mul(fe_mul(eq_inv, sel_prime), inner);
    return fe_add(q_part,
                  fe_add(fe_mul(ctx->lam_bal, p_bal),
                         fe_mul(ctx->lam_inv, p_inv)));
}

static void diffs(const fe *arr, int n, fe *base, fe *diff) {
    int h = n / 2;
    memcpy(base, arr, sizeof(fe) * h);
    for (int k = 0; k < h; k++) diff[k] = fe_sub(arr[k + h], arr[k]);
}

void sumcheck_prove(const fe *z, int N, const fe *phi, const ScCtx *ctx,
                    fe g0, const fe *gcoef, fe epsilon,
                    const Buf *transcript0, fe sigma_g,
                    fe *rounds, fe *zeta) {
    int mu = ctx->mu, mu_p = ctx->mu_p;
    fe *z_fold = malloc(sizeof(fe) * N);
    memcpy(z_fold, z, sizeof(fe) * N);
    fe *phi_fold = malloc(sizeof(fe) * BETA * N);
    memcpy(phi_fold, phi, sizeof(fe) * BETA * N);
    int phi_n = N;
    fe *eta_fold = malloc(sizeof(fe) * ctx->rows);
    fe *sgn_fold = malloc(sizeof(fe) * ctx->rows);
    fe *ent_fold = malloc(sizeof(fe) * ctx->rows);
    memcpy(eta_fold, ctx->eta, sizeof(fe) * ctx->rows);
    memcpy(sgn_fold, ctx->sgn, sizeof(fe) * ctx->rows);
    memcpy(ent_fold, ctx->ent, sizeof(fe) * ctx->rows);
    fe ev_fold[COLS], fp_fold[COLS];
    memcpy(ev_fold, ctx->ev, sizeof ev_fold);
    memcpy(fp_fold, ctx->fp, sizeof fp_fold);
    int row_n = ctx->rows, col_n = COLS;

    Buf transcript;
    buf_init(&transcript);
    buf_append_buf(&transcript, transcript0);
    pack_field_elems(&sigma_g, 1, &transcript);

    fe *z0 = malloc(sizeof(fe) * N), *zd = malloc(sizeof(fe) * N);
    fe *phi0 = malloc(sizeof(fe) * BETA * N);
    fe *phid = malloc(sizeof(fe) * BETA * N);
    fe *eta0 = malloc(sizeof(fe) * ctx->rows);
    fe *etad = malloc(sizeof(fe) * ctx->rows);
    fe *sgn0 = malloc(sizeof(fe) * ctx->rows);
    fe *sgnd = malloc(sizeof(fe) * ctx->rows);
    fe *ent0 = malloc(sizeof(fe) * ctx->rows);
    fe *entd = malloc(sizeof(fe) * ctx->rows);
    fe ev0[COLS], evd[COLS], fp0[COLS], fpd[COLS];

    for (int i = 0; i < mu; i++) {
        int rem = mu - i - 1;
        int half = 1 << rem;
        diffs(z_fold, phi_n, z0, zd);
        for (int a = 0; a < BETA; a++)
            diffs(phi_fold + a * phi_n, phi_n,
                  phi0 + a * half, phid + a * half);
        if (i < mu_p) {
            diffs(eta_fold, row_n, eta0, etad);
            diffs(sgn_fold, row_n, sgn0, sgnd);
            diffs(ent_fold, row_n, ent0, entd);
        } else {
            diffs(ev_fold, col_n, ev0, evd);
            diffs(fp_fold, col_n, fp0, fpd);
        }
        fe s_vals[DEG + 1] = {0};
        fe eq_pref = 1;
        for (int j = 0; j < i; j++)
            eq_pref = fe_mul(eq_pref,
                fe_add(fe_mul(ctx->xi[j], zeta[j]),
                       fe_mul(fe_sub(1, ctx->xi[j]), fe_sub(1, zeta[j]))));
        int sel_vars = mu_p + MU_PP - KAPPA_MASK;
        fe sel_pref = 1, selp_pref = 1, eqinv_pref = 1, eq0_pref = 1;
        for (int j = 0; j < i && j < sel_vars; j++)
            sel_pref = fe_mul(sel_pref, zeta[j]);
        for (int j = 0; j < i && j < mu_p; j++) {
            selp_pref = fe_mul(selp_pref, zeta[j]);
            eqinv_pref = fe_mul(eqinv_pref,
                fe_add(fe_mul(ctx->xi_inv[j], zeta[j]),
                       fe_mul(fe_sub(1, ctx->xi_inv[j]),
                              fe_sub(1, zeta[j]))));
        }
        for (int j = mu_p; j < i; j++)
            eq0_pref = fe_mul(eq0_pref, fe_sub(1, zeta[j]));

        for (int rest = 0; rest < half; rest++) {
            int bits[32];
            for (int k = 0; k < rem; k++)
                bits[k] = (rest >> (rem - 1 - k)) & 1;
            fe eq_rest = 1;
            for (int k = 0; k < rem; k++) {
                fe x = ctx->xi[i + 1 + k];
                eq_rest = fe_mul(eq_rest, bits[k] ? x : fe_sub(1, x));
            }
            int sel_rest = 1, selp_rest = 1;
            for (int v = i + 1; v < sel_vars; v++)
                if (v < mu && !bits[v - i - 1]) sel_rest = 0;
            for (int v = i + 1; v < mu_p; v++)
                if (!bits[v - i - 1]) selp_rest = 0;
            fe eqinv_rest = 1;
            for (int v = i + 1; v < mu_p; v++) {
                fe x = ctx->xi_inv[v];
                eqinv_rest = fe_mul(eqinv_rest,
                                    bits[v - i - 1] ? x : fe_sub(1, x));
            }
            int row_rest = 0, col = 0;
            fe ev_val = 0, fp_val = 0, eq0_col = 0;
            if (i < mu_p) {
                row_rest = rest >> MU_PP;
                col = rest & (COLS - 1);
                ev_val = ctx->ev[col];
                fp_val = ctx->fp[col];
                eq0_col = col == 0 ? 1 : 0;
            }
            for (int T = 0; T <= DEG; T++) {
                fe zval = fe_add(z0[rest], fe_mul(T, zd[rest]));
                fe phi_vals[BETA];
                for (int a = 0; a < BETA; a++)
                    phi_vals[a] = fe_add(phi0[a * half + rest],
                                         fe_mul(T, phid[a * half + rest]));
                fe eq_xi = fe_mul(eq_pref,
                    fe_mul(fe_add(fe_mul(ctx->xi[i], T),
                                  fe_mul(fe_sub(1, ctx->xi[i]),
                                         fe_sub(1, T))),
                           eq_rest));
                fe sel = i < sel_vars
                    ? fe_sub(1, sel_rest ? fe_mul(sel_pref, T) : 0)
                    : fe_sub(1, sel_pref);
                fe eta_val, sgn_val, ent_val, sel_prime, eq_inv;
                fe ev_v, fp_v, eq0_v;
                if (i < mu_p) {
                    eta_val = fe_add(eta0[row_rest],
                                     fe_mul(T, etad[row_rest]));
                    sgn_val = fe_add(sgn0[row_rest],
                                     fe_mul(T, sgnd[row_rest]));
                    ent_val = fe_add(ent0[row_rest],
                                     fe_mul(T, entd[row_rest]));
                    sel_prime = fe_sub(1, selp_rest
                                       ? fe_mul(selp_pref, T) : 0);
                    eq_inv = fe_mul(eqinv_pref,
                        fe_mul(fe_add(fe_mul(ctx->xi_inv[i], T),
                                      fe_mul(fe_sub(1, ctx->xi_inv[i]),
                                             fe_sub(1, T))),
                               eqinv_rest));
                    ev_v = ev_val; fp_v = fp_val; eq0_v = eq0_col;
                } else {
                    eta_val = eta_fold[0];
                    sgn_val = sgn_fold[0];
                    ent_val = ent_fold[0];
                    sel_prime = fe_sub(1, selp_pref);
                    eq_inv = eqinv_pref;
                    ev_v = fe_add(ev0[rest], fe_mul(T, evd[rest]));
                    fp_v = fe_add(fp0[rest], fe_mul(T, fpd[rest]));
                    eq0_v = rest == 0
                        ? fe_mul(eq0_pref, fe_sub(1, T)) : 0;
                }
                s_vals[T] = fe_add(s_vals[T],
                    g_value(ctx, zval, phi_vals, eta_val, sgn_val,
                            ent_val, ev_v, fp_v, eq_xi, sel, eq_inv,
                            sel_prime, eq0_v));
            }
        }
        /* epsilon * mask round polynomial; prefix/suffix parts are
         * T-independent and precomputed once per round */
        fe pow2rem = fe_pow(2, rem);
        fe pow2rem1 = rem ? fe_pow(2, rem - 1) : 0;
        fe mask_const = fe_mul(pow2rem, g0);
        for (int a = 0; a < i; a++) {
            fe zp = zeta[a];
            for (int j = 0; j < DEG; j++) {
                mask_const = fe_add(mask_const, fe_mul(
                    gcoef[a * DEG + j], fe_mul(zp, pow2rem)));
                zp = fe_mul(zp, zeta[a]);
            }
        }
        for (int a = i + 1; a < mu; a++)
            for (int j = 0; j < DEG; j++)
                mask_const = fe_add(mask_const,
                                    fe_mul(gcoef[a * DEG + j], pow2rem1));
        for (int T = 0; T <= DEG; T++) {
            fe mask = mask_const;
            fe tp = T;
            for (int j = 0; j < DEG; j++) {
                mask = fe_add(mask, fe_mul(gcoef[i * DEG + j],
                                           fe_mul(tp, pow2rem)));
                tp = fe_mul(tp, T);
            }
            s_vals[T] = fe_add(s_vals[T], fe_mul(epsilon, mask));
        }
        memcpy(rounds + i * (DEG + 1), s_vals, sizeof s_vals);
        pack_field_elems(s_vals, DEG + 1, &transcript);
        fe zi;
        hash_to_field("calla/zeta", transcript.data, transcript.len, 1, &zi);
        zeta[i] = zi;
        fold_array(z_fold, phi_n, zi);
        for (int a = 0; a < BETA; a++) {
            /* compact phi_fold rows to the new length */
            fe *row = phi_fold + a * phi_n;
            fold_array(row, phi_n, zi);
            memmove(phi_fold + a * (phi_n / 2), row,
                    sizeof(fe) * (phi_n / 2));
        }
        phi_n /= 2;
        if (i < mu_p) {
            fold_array(eta_fold, row_n, zi);
            fold_array(sgn_fold, row_n, zi);
            fold_array(ent_fold, row_n, zi);
            row_n /= 2;
        } else {
            fold_array(ev_fold, col_n, zi);
            fold_array(fp_fold, col_n, zi);
            col_n /= 2;
        }
    }
    buf_free(&transcript);
    free(z_fold); free(phi_fold); free(eta_fold); free(sgn_fold);
    free(ent_fold); free(z0); free(zd); free(phi0); free(phid);
    free(eta0); free(etad); free(sgn0); free(sgnd); free(ent0); free(entd);
}
