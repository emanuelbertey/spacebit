/* Sum-check prover for the lookup/balance polynomial (sumcheck.py,
 * Lemma 5.5/5.10). Round polynomials as values at 0..DEG. All
 * challenges and round values are in F = F_{q^4} (ext.c). */
#include "calla.h"

#include <stdlib.h>
#include <string.h>

fe4 g_value(const ScCtx *ctx, fe4 zval, const fe4 *phi_vals, fe4 eta_val,
            fe4 sgn_val, fe4 ent_val, fe4 ev_val, fe4 fp_val, fe4 eq_xi,
            fe4 sel, fe4 eq_inv, fe4 sel_prime, fe4 eq0_col) {
    fe4 zt;
    fe4 s_part = lookup_part(zval, phi_vals, &zt);
    fe4 q_part = fe4_add(fe4_mul(fe4_mul(eq_xi, sel), zt), s_part);
    fe4 p_bal = fe4_mul(fe4_mul(fe4_mul(sgn_val, eta_val), ev_val),
                        zval);
    fe4 inner = fe4_sub(fe4_mul(eta_val,
                                fe4_sub(fe4_mul(ctx->gamma, eq0_col),
                                        fe4_mul(fp_val, zval))),
                        fe4_mul(ent_val, eq0_col));
    fe4 p_inv = fe4_mul(fe4_mul(eq_inv, sel_prime), inner);
    return fe4_add(q_part,
                   fe4_add(fe4_mul(ctx->lam_bal, p_bal),
                           fe4_mul(ctx->lam_inv, p_inv)));
}

static void diffs4(const fe4 *arr, int n, fe4 *base, fe4 *diff) {
    int h = n / 2;
    memcpy(base, arr, sizeof(fe4) * h);
    for (int k = 0; k < h; k++) diff[k] = fe4_sub(arr[k + h], arr[k]);
}

static inline fe4 eq_term(fe4 x, fe4 t) {
    /* x*t + (1-x)*(1-t) */
    return fe4_add(fe4_mul(x, t),
                   fe4_mul(fe4_sub(fe4_one(), x),
                           fe4_sub(fe4_one(), t)));
}

void sumcheck_prove(const fe4 *z, int N, const fe4 *phi, const ScCtx *ctx,
                    fe4 g0, const fe4 *gcoef, fe4 epsilon,
                    const Buf *transcript0, fe4 sigma_g,
                    fe4 *rounds, fe4 *zeta) {
    int mu = ctx->mu, mu_p = ctx->mu_p;
    fe4 *z_fold = malloc(sizeof(fe4) * N);
    memcpy(z_fold, z, sizeof(fe4) * N);
    fe4 *phi_fold = malloc(sizeof(fe4) * BETA * N);
    memcpy(phi_fold, phi, sizeof(fe4) * BETA * N);
    int phi_n = N;
    fe4 *eta_fold = malloc(sizeof(fe4) * ctx->rows);
    fe4 *sgn_fold = malloc(sizeof(fe4) * ctx->rows);
    fe4 *ent_fold = malloc(sizeof(fe4) * ctx->rows);
    memcpy(eta_fold, ctx->eta, sizeof(fe4) * ctx->rows);
    for (int i = 0; i < ctx->rows; i++) {
        sgn_fold[i] = fe4_from_fe(ctx->sgn[i]);
        ent_fold[i] = fe4_from_fe(ctx->ent[i]);
    }
    fe4 ev_fold[COLS], fp_fold[COLS];
    memcpy(ev_fold, ctx->ev, sizeof ev_fold);
    memcpy(fp_fold, ctx->fp, sizeof fp_fold);
    int row_n = ctx->rows, col_n = COLS;

    Buf transcript;
    buf_init(&transcript);
    buf_append_buf(&transcript, transcript0);
    pack_fe4_elems(&sigma_g, 1, &transcript);

    fe4 *z0 = malloc(sizeof(fe4) * N), *zd = malloc(sizeof(fe4) * N);
    fe4 *phi0 = malloc(sizeof(fe4) * BETA * N);
    fe4 *phid = malloc(sizeof(fe4) * BETA * N);
    fe4 *eta0 = malloc(sizeof(fe4) * ctx->rows);
    fe4 *etad = malloc(sizeof(fe4) * ctx->rows);
    fe4 *sgn0 = malloc(sizeof(fe4) * ctx->rows);
    fe4 *sgnd = malloc(sizeof(fe4) * ctx->rows);
    fe4 *ent0 = malloc(sizeof(fe4) * ctx->rows);
    fe4 *entd = malloc(sizeof(fe4) * ctx->rows);
    fe4 ev0[COLS], evd[COLS], fp0[COLS], fpd[COLS];

    for (int i = 0; i < mu; i++) {
        int rem = mu - i - 1;
        int half = 1 << rem;
        diffs4(z_fold, phi_n, z0, zd);
        for (int a = 0; a < BETA; a++)
            diffs4(phi_fold + a * phi_n, phi_n,
                   phi0 + a * half, phid + a * half);
        if (i < mu_p) {
            diffs4(eta_fold, row_n, eta0, etad);
            diffs4(sgn_fold, row_n, sgn0, sgnd);
            diffs4(ent_fold, row_n, ent0, entd);
        } else {
            diffs4(ev_fold, col_n, ev0, evd);
            diffs4(fp_fold, col_n, fp0, fpd);
        }
        fe4 s_vals[DEG + 1];
        for (int T = 0; T <= DEG; T++) s_vals[T] = fe4_zero();
        fe4 eq_pref = fe4_one();
        for (int j = 0; j < i; j++)
            eq_pref = fe4_mul(eq_pref, eq_term(ctx->xi[j], zeta[j]));
        int sel_vars = mu_p + MU_PP - KAPPA_MASK;
        fe4 sel_pref = fe4_one(), selp_pref = fe4_one();
        fe4 eqinv_pref = fe4_one(), eq0_pref = fe4_one();
        for (int j = 0; j < i && j < sel_vars; j++)
            sel_pref = fe4_mul(sel_pref, zeta[j]);
        for (int j = 0; j < i && j < mu_p; j++) {
            selp_pref = fe4_mul(selp_pref, zeta[j]);
            eqinv_pref = fe4_mul(eqinv_pref,
                                 eq_term(ctx->xi_inv[j], zeta[j]));
        }
        for (int j = mu_p; j < i; j++)
            eq0_pref = fe4_mul(eq0_pref, fe4_sub(fe4_one(), zeta[j]));
        /* per-T factors, shared by every rest position */
        fe4 eq_pref_t[DEG + 1], eqinv_pref_t[DEG + 1];
        fe4 sel_t[DEG + 1], selp_t[DEG + 1];
        for (int T = 0; T <= DEG; T++) {
            eq_pref_t[T] = fe4_mul(eq_pref,
                                   eq_term(ctx->xi[i],
                                           fe4_from_fe(T)));
            eqinv_pref_t[T] = i < mu_p
                ? fe4_mul(eqinv_pref,
                          eq_term(ctx->xi_inv[i], fe4_from_fe(T)))
                : eqinv_pref;
            sel_t[T] = fe4_sub(fe4_one(),
                               fe4_scale_small(sel_pref, T));
            selp_t[T] = fe4_sub(fe4_one(),
                                fe4_scale_small(selp_pref, T));
        }
        fe4 sel_const = fe4_sub(fe4_one(), sel_pref);
        fe4 selp_const = fe4_sub(fe4_one(), selp_pref);

        for (int rest = 0; rest < half; rest++) {
            int bits[32];
            for (int k = 0; k < rem; k++)
                bits[k] = (rest >> (rem - 1 - k)) & 1;
            fe4 eq_rest = fe4_one();
            for (int k = 0; k < rem; k++) {
                fe4 x = ctx->xi[i + 1 + k];
                eq_rest = fe4_mul(eq_rest,
                                  bits[k] ? x
                                          : fe4_sub(fe4_one(), x));
            }
            int sel_rest = 1, selp_rest = 1;
            for (int v = i + 1; v < sel_vars; v++)
                if (v < mu && !bits[v - i - 1]) sel_rest = 0;
            for (int v = i + 1; v < mu_p; v++)
                if (!bits[v - i - 1]) selp_rest = 0;
            fe4 eqinv_rest = fe4_one();
            for (int v = i + 1; v < mu_p; v++) {
                fe4 x = ctx->xi_inv[v];
                eqinv_rest = fe4_mul(eqinv_rest,
                                     bits[v - i - 1]
                                         ? x
                                         : fe4_sub(fe4_one(), x));
            }
            int row_rest = 0, col = 0;
            fe4 ev_val = fe4_zero(), fp_val = fe4_zero();
            fe4 eq0_col = fe4_zero();
            if (i < mu_p) {
                row_rest = rest >> MU_PP;
                col = rest & (COLS - 1);
                ev_val = ctx->ev[col];
                fp_val = ctx->fp[col];
                eq0_col = col == 0 ? fe4_one() : fe4_zero();
            }
            for (int T = 0; T <= DEG; T++) {
                fe4 zval = fe4_add(z0[rest], fe4_scale_small(zd[rest], T));
                fe4 phi_vals[BETA];
                for (int a = 0; a < BETA; a++)
                    phi_vals[a] = fe4_add(phi0[a * half + rest],
                                          fe4_scale_small(phid[a * half + rest], T));
                fe4 eq_xi = fe4_mul(eq_pref_t[T], eq_rest);
                fe4 sel = i < sel_vars
                    ? (sel_rest ? sel_t[T] : fe4_one())
                    : sel_const;
                fe4 eta_val, sgn4, ent4, sel_prime, eq_inv;
                fe4 ev_v, fp_v, eq0_v;
                if (i < mu_p) {
                    eta_val = fe4_add(eta0[row_rest],
                                      fe4_scale_small(etad[row_rest], T));
                    sgn4 = fe4_add(sgn0[row_rest],
                                   fe4_scale_small(sgnd[row_rest], T));
                    ent4 = fe4_add(ent0[row_rest],
                                   fe4_scale_small(entd[row_rest], T));
                    sel_prime = selp_rest ? selp_t[T] : fe4_one();
                    eq_inv = fe4_mul(eqinv_pref_t[T], eqinv_rest);
                    ev_v = ev_val; fp_v = fp_val; eq0_v = eq0_col;
                } else {
                    eta_val = eta_fold[0];
                    sgn4 = sgn_fold[0];
                    ent4 = ent_fold[0];
                    sel_prime = selp_const;
                    eq_inv = eqinv_pref;
                    ev_v = fe4_add(ev0[rest], fe4_scale_small(evd[rest], T));
                    fp_v = fe4_add(fp0[rest], fe4_scale_small(fpd[rest], T));
                    eq0_v = rest == 0
                        ? fe4_scale(eq0_pref, fe_sub(1, T))
                        : fe4_zero();
                }
                s_vals[T] = fe4_add(s_vals[T],
                    g_value(ctx, zval, phi_vals, eta_val, sgn4,
                            ent4, ev_v, fp_v, eq_xi, sel, eq_inv,
                            sel_prime, eq0_v));
            }
        }
        /* epsilon * mask round polynomial; prefix/suffix parts are
         * T-independent and precomputed once per round */
        fe pow2rem = fe_pow(2, rem);
        fe pow2rem1 = rem ? fe_pow(2, rem - 1) : 0;
        fe4 mask_const = fe4_scale(g0, pow2rem);
        for (int a = 0; a < i; a++) {
            fe4 zp = zeta[a];
            for (int j = 0; j < DEG; j++) {
                mask_const = fe4_add(mask_const, fe4_scale(
                    fe4_mul(gcoef[a * DEG + j], zp), pow2rem));
                zp = fe4_mul(zp, zeta[a]);
            }
        }
        for (int a = i + 1; a < mu; a++)
            for (int j = 0; j < DEG; j++)
                mask_const = fe4_add(mask_const,
                                     fe4_scale(gcoef[a * DEG + j],
                                               pow2rem1));
        for (int T = 0; T <= DEG; T++) {
            fe4 mask = mask_const;
            fe tp = T;
            for (int j = 0; j < DEG; j++) {
                mask = fe4_add(mask, fe4_scale(gcoef[i * DEG + j],
                                               fe_mul(tp, pow2rem)));
                tp = fe_mul(tp, T);
            }
            s_vals[T] = fe4_add(s_vals[T], fe4_mul(epsilon, mask));
        }
        memcpy(rounds + i * (DEG + 1), s_vals, sizeof s_vals);
        pack_fe4_elems(s_vals, DEG + 1, &transcript);
        fe4 zi;
        hash_to_fe4("calla/zeta", transcript.data, transcript.len, 1, &zi);
        zeta[i] = zi;
        fold_array4(z_fold, phi_n, zi);
        for (int a = 0; a < BETA; a++) {
            /* compact phi_fold rows to the new length */
            fe4 *row = phi_fold + a * phi_n;
            fold_array4(row, phi_n, zi);
            memmove(phi_fold + a * (phi_n / 2), row,
                    sizeof(fe4) * (phi_n / 2));
        }
        phi_n /= 2;
        if (i < mu_p) {
            fold_array4(eta_fold, row_n, zi);
            fold_array4(sgn_fold, row_n, zi);
            fold_array4(ent_fold, row_n, zi);
            row_n /= 2;
        } else {
            fold_array4(ev_fold, col_n, zi);
            fold_array4(fp_fold, col_n, zi);
            col_n /= 2;
        }
    }
    buf_free(&transcript);
    free(z_fold); free(phi_fold); free(eta_fold); free(sgn_fold);
    free(ent_fold); free(z0); free(zd); free(phi0); free(phid);
    free(eta0); free(etad); free(sgn0); free(sgnd); free(ent0); free(entd);
}
