/* LNP22 argument (Appendix C, Algorithm 7) for linear constant-term
 * constraints, exact bimodal rejection sampling (Remark C.4) and
 * Fiat-Shamir. Port of lnp22.py. */
#include "calla.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

static void pack_into(Buf *b, const fe *polys, int count) {
    pack_field_elems(polys, count, b);
}

static void challenge(const Buf *statement, const fe *t_p,
                      const fe *p_hat, const fe *t_y, const fe *t_phi,
                      const fe *v, int64_t c[D_RING]) {
    Buf data;
    buf_init(&data);
    const char *tag = "calla/lnp22/c|";
    buf_append(&data, tag, strlen(tag));
    buf_append_buf(&data, statement);
    pack_into(&data, t_p, K_PADS * D_RING);
    pack_into(&data, p_hat, K_PADS * D_RING);
    pack_into(&data, t_y, D_RING);
    pack_into(&data, t_phi, D_RING);
    pack_into(&data, v, D_RING);
    uint8_t stream[4096];
    shake256(data.data, data.len, stream, sizeof stream);
    buf_free(&data);
    int vals[64], got = 0;
    for (int i = 0; i < 4096 && got < 64; i++)
        if (stream[i] < 250) vals[got++] = stream[i] % 5 - 2;
    memset(c, 0, sizeof(int64_t) * D_RING);
    c[0] = vals[0];
    for (int i = 1; i < 64; i++) {
        c[i] = vals[i];
        c[D_RING - i] = -vals[i];
    }   /* c[64] = 0, c* = c */
}

static void psi_theta(const Buf *statement, const fe *t_p,
                      const fe *p_hat, int n_constraints,
                      fe *psi /* K_PADS x n_constraints */,
                      fe *theta /* K_PADS x d, may be NULL */) {
    Buf data;
    buf_init(&data);
    buf_append_buf(&data, statement);
    pack_into(&data, t_p, K_PADS * D_RING);
    hash_to_field("calla/lnp22/psi", data.data, data.len,
                  K_PADS * n_constraints, psi);
    if (theta) {
        pack_into(&data, p_hat, K_PADS * D_RING);
        hash_to_field("calla/lnp22/theta", data.data, data.len,
                      K_PADS * D_RING, theta);
    }
    buf_free(&data);
}

/* Batch the ncon constraints per pad first: combined[i] =
 * sum_j psi_ij * constraints[j]. This is exactly the psi-batching
 * LNP22 does inside phiData/p_hat, done before the NTTs so the
 * 12 F_q component constraints cost 4 combined ones, not 12. */
static void combine_constraints(const LNPParams *par,
                                const Constraint *constraints,
                                int ncon, const fe *psi,
                                Constraint combined[K_PADS]) {
    int m_w = par->m_w, n_m = par->n_m;
    for (int i = 0; i < K_PADS; i++) {
        combined[i].a_x = calloc(m_w * D_RING, sizeof(fe));
        combined[i].a_m = calloc(n_m * D_RING, sizeof(fe));
        combined[i].target = 0;
        for (int j = 0; j < ncon; j++) {
            fe coef = psi[i * ncon + j];
            if (!coef) continue;
            for (int k = 0; k < m_w * D_RING; k++)
                if (constraints[j].a_x[k])
                    combined[i].a_x[k] = fe_add(
                        combined[i].a_x[k],
                        fe_mul(coef, constraints[j].a_x[k]));
            for (int k = 0; k < n_m * D_RING; k++)
                if (constraints[j].a_m[k])
                    combined[i].a_m[k] = fe_add(
                        combined[i].a_m[k],
                        fe_mul(coef, constraints[j].a_m[k]));
            combined[i].target = fe_add(
                combined[i].target,
                fe_mul(coef, constraints[j].target));
        }
    }
}
static void combined_free(Constraint combined[K_PADS]) {
    for (int i = 0; i < K_PADS; i++) {
        free(combined[i].a_x);
        free(combined[i].a_m);
    }
}

/* Linear coefficients (a_x, a_m) and constant b of phiData:
 * phiData(w) = <a_x, x> + <a_m, m> + b (ring elements), from the
 * per-pad combined constraints. */
static void phi_data_coeffs(const LNPParams *par,
                            const Constraint *combined,
                            const NttPolys *con_ax,
                            const NttPolys *con_am,
                            const fe *theta,
                            const NttPolys *theta_ntt,
                            const fe *p_hat, fe *a_x, fe *a_m, fe *b) {
    int m_w = par->m_w, n_m = par->n_m;
    memset(a_x, 0, sizeof(fe) * m_w * D_RING);
    memset(a_m, 0, sizeof(fe) * n_m * D_RING);
    memset(b, 0, sizeof(fe) * D_RING);
    fe *tmp = malloc(sizeof(fe) * D_RING);
    for (int i = 0; i < K_PADS; i++) {
        for (int s = 0; s < m_w; s++) {
            const fe *slot = combined[i].a_x + s * D_RING;
            int nonzero = 0;
            for (int k = 0; k < D_RING; k++) nonzero |= slot[k] != 0;
            if (!nonzero) continue;
            mul_ntt(tmp, theta_ntt, i, &con_ax[i], s);
            for (int k = 0; k < D_RING; k++)
                a_x[s * D_RING + k] =
                    fe_add(a_x[s * D_RING + k], tmp[k]);
        }
        for (int s = 0; s < n_m; s++) {
            const fe *slot = combined[i].a_m + s * D_RING;
            int nonzero = 0;
            for (int k = 0; k < D_RING; k++) nonzero |= slot[k] != 0;
            if (!nonzero) continue;
            mul_ntt(tmp, theta_ntt, i, &con_am[i], s);
            for (int k = 0; k < D_RING; k++)
                a_m[s * D_RING + k] =
                    fe_add(a_m[s * D_RING + k], tmp[k]);
        }
        for (int k = 0; k < D_RING; k++)
            b[k] = fe_sub(b[k], fe_mul(combined[i].target,
                                       theta[i * D_RING + k]));
        fe prod[D_RING];
        poly_mul_uniform(prod, theta + i * D_RING, p_hat + i * D_RING);
        poly_sub(b, b, prod);
    }
    free(tmp);
}


static int all_zero_fe(const fe *a, int n) {
    for (int i = 0; i < n; i++) if (a[i]) return 0;
    return 1;
}
static void ntt_maybe(const fe *polys, int count, NttPolys *out) {
    if (all_zero_fe(polys, count * D_RING)) {
        out->count = 0;
        out->v[0] = out->v[1] = out->v[2] = NULL;
    } else {
        ntt_from_fe(polys, count, out);
    }
}

int lnp_prove(const LNPParams *par, const int64_t *x, const fe *m,
              const int64_t *rho, const fe *t_a, const fe *t_b,
              const Constraint *constraints, int ncon,
              const Buf *statement, Rng *rng, LNPProof *out) {
    (void)t_a; (void)t_b;
    int m_w = par->m_w, n_m = par->n_m;
    fe *p = malloc(sizeof(fe) * K_PADS * D_RING);
    for (int i = 0; i < K_PADS * D_RING; i++) p[i] = rng_field(rng);
    for (int i = 0; i < K_PADS; i++) p[i * D_RING] = 0;
    fe *t_p = malloc(sizeof(fe) * K_PADS * D_RING);
    matvec_small(t_p, par->B_p, K_PADS, R_RHO, rho);
    for (int i = 0; i < K_PADS * D_RING; i++)
        t_p[i] = fe_add(t_p[i], p[i]);

    fe *psi = malloc(sizeof(fe) * K_PADS * ncon);
    psi_theta(statement, t_p, NULL, ncon, psi, NULL);
    Constraint combined[K_PADS];
    combine_constraints(par, constraints, ncon, psi, combined);
    NttPolys con_ax[K_PADS], con_am[K_PADS], x_ntt;
    for (int i = 0; i < K_PADS; i++) {
        ntt_maybe(combined[i].a_x, m_w, &con_ax[i]);
        ntt_maybe(combined[i].a_m, n_m, &con_am[i]);
    }
    ntt_from_small(x, m_w, &x_ntt);
    fe *f_vals = malloc(sizeof(fe) * K_PADS * D_RING);
    for (int i = 0; i < K_PADS; i++) {
        fe fx[D_RING], fm[D_RING];
        if (con_ax[i].count) dot_ntt(fx, &con_ax[i], m_w, &x_ntt);
        else memset(fx, 0, sizeof fx);
        dot_uniform(fm, combined[i].a_m, n_m, m);
        poly_add(f_vals + i * D_RING, fx, fm);
        f_vals[i * D_RING] = fe_sub(f_vals[i * D_RING],
                                    combined[i].target);
        if (f_vals[i * D_RING] != 0) return -1;   /* honest witness */
    }
    fe *p_hat = malloc(sizeof(fe) * K_PADS * D_RING);
    memcpy(p_hat, p, sizeof(fe) * K_PADS * D_RING);
    for (int i = 0; i < K_PADS; i++)
        for (int k = 0; k < D_RING; k++)
            p_hat[i * D_RING + k] = fe_add(p_hat[i * D_RING + k],
                                           f_vals[i * D_RING + k]);
    fe *theta = malloc(sizeof(fe) * K_PADS * D_RING);
    psi_theta(statement, t_p, p_hat, ncon, psi, theta);
    NttPolys theta_ntt, rho_ntt;
    ntt_from_fe(theta, K_PADS, &theta_ntt);
    ntt_from_small(rho, R_RHO, &rho_ntt);
    fe *a_x = malloc(sizeof(fe) * m_w * D_RING);
    fe *a_m = malloc(sizeof(fe) * n_m * D_RING);
    fe b[D_RING];
    phi_data_coeffs(par, combined, con_ax, con_am, theta,
                    &theta_ntt, p_hat, a_x, a_m, b);
    NttPolys a_x_ntt, a_m_ntt;
    ntt_from_fe(a_x, m_w, &a_x_ntt);
    ntt_from_fe(a_m, n_m, &a_m_ntt);
    fe b_phi_rho[D_RING];
    dot_ntt(b_phi_rho, &par->B_phi_ntt, R_RHO, &rho_ntt);

    int64_t *y = malloc(sizeof(int64_t) * m_w * D_RING);
    int64_t *y_rho = malloc(sizeof(int64_t) * R_RHO * D_RING);
    int64_t *z = malloc(sizeof(int64_t) * m_w * D_RING);
    int64_t *z_rho = malloc(sizeof(int64_t) * R_RHO * D_RING);
    int64_t *vx = malloc(sizeof(int64_t) * m_w * D_RING);
    int64_t v_rho[R_RHO * D_RING];

    for (int attempt = 1; attempt <= 500; attempt++) {
        for (int i = 0; i < m_w * D_RING; i++)
            y[i] = llrint(rng_gauss(rng) * par->sigma);
        for (int i = 0; i < R_RHO * D_RING; i++)
            y_rho[i] = llrint(rng_gauss(rng) * par->sigma_rho);
        NttPolys y_ntt, y_rho_ntt;
        ntt_from_small(y, m_w, &y_ntt);
        ntt_from_small(y_rho, R_RHO, &y_rho_ntt);
        fe t_y[KAPPA * D_RING], tmp[KAPPA * D_RING];
        matvec_ntt(t_y, &par->A_ntt, KAPPA, m_w, &y_ntt);
        matvec_ntt(tmp, &par->A_rho_ntt, KAPPA, R_RHO, &y_rho_ntt);
        for (int i = 0; i < KAPPA * D_RING; i++)
            t_y[i] = fe_add(t_y[i], tmp[i]);
        fe *b_y_rho = malloc(sizeof(fe) * n_m * D_RING);
        fe b_p_y_rho[K_PADS * D_RING];
        matvec_ntt(b_y_rho, &par->B_ntt, n_m, R_RHO, &y_rho_ntt);
        matvec_ntt(b_p_y_rho, &par->B_p_ntt, K_PADS, R_RHO, &y_rho_ntt);
        fe neg_b_y_rho_max[4 * D_RING];
        fe *neg_b_y_rho = malloc(sizeof(fe) * n_m * D_RING);
        for (int i = 0; i < n_m * D_RING; i++)
            neg_b_y_rho[i] = fe_neg(b_y_rho[i]);
        for (int i = 0; i < K_PADS * D_RING; i++)
            neg_b_y_rho_max[i] = fe_neg(b_p_y_rho[i]);
        fe d1[D_RING], d2[D_RING], d3[D_RING], phi1[D_RING];
        dot_ntt(d1, &a_x_ntt, m_w, &y_ntt);
        NttPolys neg_b_ntt, neg_bp_ntt;
        ntt_from_fe(neg_b_y_rho, n_m, &neg_b_ntt);
        ntt_from_fe(neg_b_y_rho_max, K_PADS, &neg_bp_ntt);
        dot_ntt(d2, &a_m_ntt, n_m, &neg_b_ntt);
        dot_ntt(d3, &theta_ntt, K_PADS, &neg_bp_ntt);
        ntt_free(&neg_b_ntt);
        ntt_free(&neg_bp_ntt);
        poly_add(phi1, d1, d2);
        poly_add(phi1, phi1, d3);
        fe t_phi[D_RING], v[D_RING];
        poly_add(t_phi, b_phi_rho, phi1);
        dot_ntt(v, &par->B_phi_ntt, R_RHO, &y_rho_ntt);
        ntt_free(&y_ntt);
        ntt_free(&y_rho_ntt);
        free(b_y_rho);
        free(neg_b_y_rho);

        int64_t c[D_RING];
        challenge(statement, t_p, p_hat, t_y, t_phi, v, c);
        for (int s = 0; s < m_w; s++)
            poly_mul_small_small(vx + s * D_RING, c, x + s * D_RING);
        for (int s = 0; s < R_RHO; s++)
            poly_mul_small_small(v_rho + s * D_RING, c, rho + s * D_RING);
        int sign = rng_double(rng) < 0.5 ? 1 : -1;
        for (int i = 0; i < m_w * D_RING; i++) z[i] = y[i] + sign * vx[i];
        for (int i = 0; i < R_RHO * D_RING; i++)
            z_rho[i] = y_rho[i] + sign * v_rho[i];
        /* exact bimodal rejection: accept with prob 1/cosh(inner) */
        double inner = 0;
        for (int i = 0; i < m_w * D_RING; i++)
            inner += (double)z[i] * (double)vx[i];
        inner /= par->sigma * par->sigma;
        double inner_rho = 0;
        for (int i = 0; i < R_RHO * D_RING; i++)
            inner_rho += (double)z_rho[i] * (double)v_rho[i];
        inner += inner_rho / (par->sigma_rho * par->sigma_rho);
        double ai = fabs(inner);
        double log_accept = -(ai - log(2.0) + log1p(exp(-2 * ai)));
        if (log(rng_double(rng)) < (log_accept < 0 ? log_accept : 0)) {
            out->t_p = t_p;
            out->p_hat = p_hat;
            memcpy(out->t_phi, t_phi, sizeof t_phi);
            memcpy(out->c, c, sizeof c);
            out->sign = sign;
            out->z = z;
            out->z_rho = z_rho;
            out->attempts = attempt;
            free(p); free(psi); free(f_vals); free(theta);
            free(a_x); free(a_m); free(y); free(y_rho); free(vx);
            for (int i = 0; i < K_PADS; i++) {
                ntt_free(&con_ax[i]);
                ntt_free(&con_am[i]);
            }
            combined_free(combined);
            ntt_free(&x_ntt); ntt_free(&theta_ntt); ntt_free(&rho_ntt);
            ntt_free(&a_x_ntt); ntt_free(&a_m_ntt);
            return 0;
        }
    }
    return -1;
}

bool lnp_verify(const LNPParams *par, const fe *t_a, const fe *t_b,
                const Constraint *constraints, int ncon,
                const Buf *statement, const LNPProof *proof) {
    int m_w = par->m_w, n_m = par->n_m;
    if (proof->sign != 1 && proof->sign != -1) return false;
    for (int i = 0; i < K_PADS; i++)
        if (proof->p_hat[i * D_RING] != 0) return false;
    double norm = 0;
    for (int i = 0; i < m_w * D_RING; i++)
        norm += (double)proof->z[i] * proof->z[i];
    if (norm > par->sigma * par->sigma * 2 * m_w * D_RING) return false;
    norm = 0;
    for (int i = 0; i < R_RHO * D_RING; i++)
        norm += (double)proof->z_rho[i] * proof->z_rho[i];
    if (norm > par->sigma_rho * par->sigma_rho * 2 * R_RHO * D_RING)
        return false;

    fe *psi = malloc(sizeof(fe) * K_PADS * ncon);
    fe *theta = malloc(sizeof(fe) * K_PADS * D_RING);
    psi_theta(statement, proof->t_p, proof->p_hat, ncon, psi, theta);
    Constraint combined[K_PADS];
    combine_constraints(par, constraints, ncon, psi, combined);
    NttPolys con_ax[K_PADS], con_am[K_PADS], theta_ntt, z_ntt, z_rho_ntt;
    for (int i = 0; i < K_PADS; i++) {
        ntt_maybe(combined[i].a_x, m_w, &con_ax[i]);
        ntt_maybe(combined[i].a_m, n_m, &con_am[i]);
    }
    ntt_from_fe(theta, K_PADS, &theta_ntt);
    ntt_from_small(proof->z, m_w, &z_ntt);
    ntt_from_small(proof->z_rho, R_RHO, &z_rho_ntt);
    fe *a_x = malloc(sizeof(fe) * m_w * D_RING);
    fe *a_m = malloc(sizeof(fe) * n_m * D_RING);
    fe b[D_RING];
    phi_data_coeffs(par, combined, con_ax, con_am, theta,
                    &theta_ntt, proof->p_hat, a_x, a_m, b);
    NttPolys a_x_ntt, a_m_ntt;
    ntt_from_fe(a_x, m_w, &a_x_ntt);
    ntt_from_fe(a_m, n_m, &a_m_ntt);
    int64_t c[D_RING];
    for (int i = 0; i < D_RING; i++) c[i] = proof->sign * proof->c[i];

    /* t_y from A z + A_rho z_rho = c' t_A + t_y */
    fe t_y[KAPPA * D_RING], tmp[KAPPA * D_RING], c_ta[KAPPA * D_RING];
    matvec_ntt(t_y, &par->A_ntt, KAPPA, m_w, &z_ntt);
    matvec_ntt(tmp, &par->A_rho_ntt, KAPPA, R_RHO, &z_rho_ntt);
    scalar_mul_polys_small(c_ta, c, t_a, KAPPA);
    for (int i = 0; i < KAPPA * D_RING; i++)
        t_y[i] = fe_sub(fe_add(t_y[i], tmp[i]), c_ta[i]);

    fe *z_m = malloc(sizeof(fe) * n_m * D_RING);
    fe *b_z_rho = malloc(sizeof(fe) * n_m * D_RING);
    scalar_mul_polys_small(z_m, c, t_b, n_m);
    matvec_ntt(b_z_rho, &par->B_ntt, n_m, R_RHO, &z_rho_ntt);
    for (int i = 0; i < n_m * D_RING; i++)
        z_m[i] = fe_sub(z_m[i], b_z_rho[i]);
    fe z_p[K_PADS * D_RING], b_p_z_rho[K_PADS * D_RING];
    scalar_mul_polys_small(z_p, c, proof->t_p, K_PADS);
    matvec_ntt(b_p_z_rho, &par->B_p_ntt, K_PADS, R_RHO, &z_rho_ntt);
    for (int i = 0; i < K_PADS * D_RING; i++)
        z_p[i] = fe_sub(z_p[i], b_p_z_rho[i]);

    int64_t c2[D_RING];
    poly_mul_small_small(c2, c, c);
    fe c2_b[D_RING];
    poly_mul_small(c2_b, b, c2);
    fe d1[D_RING], d2[D_RING], d3[D_RING], sum[D_RING];
    dot_ntt(d1, &a_x_ntt, m_w, &z_ntt);
    NttPolys z_m_ntt, z_p_ntt;
    ntt_from_fe(z_m, n_m, &z_m_ntt);
    ntt_from_fe(z_p, K_PADS, &z_p_ntt);
    dot_ntt(d2, &a_m_ntt, n_m, &z_m_ntt);
    poly_add(sum, d1, d2);
    fe term1[D_RING], term3[D_RING], c_tphi[D_RING], bphi_zrho[D_RING];
    poly_mul_small(term1, sum, c);
    dot_ntt(d3, &theta_ntt, K_PADS, &z_p_ntt);
    ntt_free(&z_m_ntt);
    ntt_free(&z_p_ntt);
    poly_mul_small(term3, d3, c);
    poly_mul_small(c_tphi, proof->t_phi, c);
    dot_ntt(bphi_zrho, &par->B_phi_ntt, R_RHO, &z_rho_ntt);
    fe v[D_RING];
    for (int k = 0; k < D_RING; k++)
        v[k] = fe_sub(fe_add(fe_add(term1[k], c2_b[k]), term3[k]),
                      fe_sub(c_tphi[k], bphi_zrho[k]));

    int64_t c_expect[D_RING];
    challenge(statement, proof->t_p, proof->p_hat, t_y, proof->t_phi,
              v, c_expect);
    bool ok = memcmp(c_expect, proof->c, sizeof c_expect) == 0;
    free(psi); free(theta); free(a_x); free(a_m);
    free(z_m); free(b_z_rho);
    for (int i = 0; i < K_PADS; i++) {
        ntt_free(&con_ax[i]);
        ntt_free(&con_am[i]);
    }
    combined_free(combined);
    ntt_free(&theta_ntt); ntt_free(&z_ntt); ntt_free(&z_rho_ntt);
    ntt_free(&a_x_ntt); ntt_free(&a_m_ntt);
    return ok;
}
