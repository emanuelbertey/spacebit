/* CALLA arithmetization + sum-check nucleus with ABDLOP commitment
 * before the sum-check challenges and the LNP22 argument binding
 * y, y_eta, G(zeta) to it. Port of nucleus.py prove_full/verify_full.
 * All challenges (gamma, tau, theta, lambda, xi, lambda_bal,
 * lambda_inv, xi_inv, epsilon, zeta) are in F = F_{q^4} as in
 * the paper; eta, masks, G coefficients, sigma_G, round values
 * and y/y_eta/G(zeta) are F elements, committed in m as 4 F_q
 * coefficients each. */
#include "calla.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

static void challenges_head(const fe *commitments, int nu,
                            fe4 *gamma, fe4 *tau, fe4 *theta,
                            Buf *cm_bytes) {
    buf_init(cm_bytes);
    for (int i = 0; i < nu; i++)
        pack_field_elems(commitments + i * H_ROWS, H_ROWS, cm_bytes);
    fe4 head[2 + ID_LIMBS];
    hash_to_fe4("calla/head", cm_bytes->data, cm_bytes->len,
                2 + ID_LIMBS, head);
    *gamma = head[0];
    *tau = head[1];
    memcpy(theta, head + 2, sizeof(fe4) * ID_LIMBS);
}

static void public_vectors(const int *sigmas, int nu, int rows, fe4 tau,
                           const fe4 *theta, fe *sgn, fe *ent,
                           fe4 *ev, fe4 *fp) {
    for (int i = 0; i < rows; i++) sgn[i] = ent[i] = 0;
    for (int i = 0; i < nu; i++) {
        sgn[i] = sigmas[i] == 0 ? 1 : Q - 1;
        ent[i] = 1;
    }
    for (int i = 0; i < COLS; i++) ev[i] = fp[i] = fe4_zero();
    fe4 tau_pow = fe4_one();
    for (int j = 0; j < AMT_LIMBS; j++) {
        ev[j] = tau_pow;
        tau_pow = fe4_mul(tau_pow, tau);
    }
    tau_pow = fe4_one();
    fe4 tau_m_beta = fe4_sub(tau, fe4_from_fe(BETA));
    for (int j = 0; j < QUO_LIMBS; j++) {
        ev[AMT_LIMBS + j] = fe4_mul(tau_m_beta, tau_pow);
        tau_pow = fe4_mul(tau_pow, tau);
    }
    for (int j = 0; j < ID_LIMBS; j++)
        fp[AMT_LIMBS + QUO_LIMBS + j] = theta[j];
}

/* F elements committed in m: masks | eta | g0 | gcoef */
static int m_fe4_count(int rows, int mu) {
    return (1 << KAPPA_MASK) + rows + 1 + mu * DEG;
}
static int m_polys(int rows, int mu) {
    return (4 * m_fe4_count(rows, mu) + D_RING - 1) / D_RING;
}

static void lnp_statement(const Buf *cm_bytes, fe4 sigma_g,
                          const fe4 *rounds, int mu, fe4 y, fe4 y_eta,
                          fe4 g_val, const fe *t_a, const fe *t_b,
                          int n_m, Buf *out) {
    buf_init(out);
    buf_append_buf(out, cm_bytes);
    fe4 head[4];
    head[0] = sigma_g; head[1] = y; head[2] = y_eta; head[3] = g_val;
    pack_fe4_elems(head, 4, out);
    pack_fe4_elems(rounds, mu * (DEG + 1), out);
    pack_field_elems(t_a, KAPPA * D_RING, out);
    pack_field_elems(t_b, n_m * D_RING, out);
}

int prove_full(const Params *params, Entry *entries, int nu, Rng *rng,
               Proof *out) {
    if (compute_quotients(entries, nu) != 0) return -1;
    memset(out, 0, sizeof *out);
    out->nu = nu;
    out->commitments = malloc(sizeof(fe) * nu * H_ROWS);
    for (int i = 0; i < nu; i++)
        tcom(params, &entries[i], out->commitments + i * H_ROWS);
    fe4 gamma, tau, theta[ID_LIMBS];
    Buf cm_bytes;
    challenges_head(out->commitments, nu, &gamma, &tau, theta,
                    &cm_bytes);

    Layout layout;
    layout_init(&layout, entries, nu);
    int rows = layout.rows, mu = layout.mu, mu_p = layout.mu_p;
    out->rows = rows; out->mu = mu; out->mu_p = mu_p;
    out->m_w = witness_polys(nu);

    fe4 *eta = calloc(rows, sizeof(fe4));
    for (int i = 0; i < nu; i++) {
        uint8_t ids[ID_LIMBS];
        entry_id_limbs(&entries[i], ids);
        fe4 f = fe4_zero();
        for (int j = 0; j < ID_LIMBS; j++)
            f = fe4_add(f, fe4_scale(theta[j], ids[j]));
        eta[i] = fe4_inv(fe4_sub(gamma, f));
    }
    eta[rows - 1] = rng_fe4(rng);          /* reserved slot mask */

    fe4 *z = malloc(sizeof(fe4) * layout.N);
    for (int p = 0; p < layout.N; p++)
        z[p] = fe4_from_fe(layout.z[p]);
    for (int p = layout.mask_start; p < layout.N; p++)
        z[p] = rng_fe4(rng);

    fe4 g0 = rng_fe4(rng);
    fe4 *gcoef = malloc(sizeof(fe4) * mu * DEG);
    fe4 gcoef_sum = fe4_zero();
    for (int i = 0; i < mu * DEG; i++) {
        gcoef[i] = rng_fe4(rng);
        gcoef_sum = fe4_add(gcoef_sum, gcoef[i]);
    }
    fe4 sigma_g = fe4_add(fe4_scale(g0, fe_pow(2, mu)),
                          fe4_scale(gcoef_sum, fe_pow(2, mu - 1)));
    out->sigma_g = sigma_g;

    /* ABDLOP commitment of the witness, before sum-check challenges.
     * x: dense packed centered limbs. m: masks | eta | g0 | gcoef,
     * each an F element stored as 4 F_q coefficients. */
    int m_w = out->m_w;
    int64_t *x_wit = calloc(m_w * D_RING, sizeof(int64_t));
    int limb_idx = 0;
    for (int i = 0; i < nu; i++) {
        uint8_t amt[AMT_LIMBS], ids[ID_LIMBS], blind[BLIND_LIMBS];
        entry_amt_limbs(&entries[i], amt);
        entry_id_limbs(&entries[i], ids);
        entry_blind_limbs(&entries[i], blind);
        for (int j = 0; j < AMT_LIMBS; j++)
            x_wit[limb_idx++] = amt[j] - DIGIT_CENTER;
        for (int j = 0; j < QUO_LIMBS; j++)
            x_wit[limb_idx++] = entries[i].quotient[j] - DIGIT_CENTER;
        for (int j = 0; j < ID_LIMBS; j++)
            x_wit[limb_idx++] = ids[j] - DIGIT_CENTER;
        for (int j = 0; j < BLIND_LIMBS; j++)
            x_wit[limb_idx++] = blind[j] - DIGIT_CENTER;
    }
    int n_m = m_polys(rows, mu);
    out->n_m = n_m;
    fe *m_wit = calloc(n_m * D_RING, sizeof(fe));
    fe4 *m4 = (fe4 *)m_wit;
    memcpy(m4, z + layout.mask_start,
           sizeof(fe4) * (1 << KAPPA_MASK));
    memcpy(m4 + (1 << KAPPA_MASK), eta, sizeof(fe4) * rows);
    m4[(1 << KAPPA_MASK) + rows] = g0;
    memcpy(m4 + (1 << KAPPA_MASK) + rows + 1, gcoef,
           sizeof(fe4) * mu * DEG);
    int64_t *rho = malloc(sizeof(int64_t) * R_RHO * D_RING);
    for (int i = 0; i < R_RHO * D_RING; i++)
        rho[i] = llrint(rng_gauss(rng) * RHO_STD);
    LNPParams par;
    setup_lnp(nu, n_m, &par);
    out->t_a = malloc(sizeof(fe) * KAPPA * D_RING);
    out->t_b = malloc(sizeof(fe) * n_m * D_RING);
    abd_commit(&par, x_wit, m_wit, rho, out->t_a, out->t_b);

    /* challenges after sigma_G, t_A, t_B */
    Buf seed;
    buf_init(&seed);
    buf_append_buf(&seed, &cm_bytes);
    pack_fe4_elems(&sigma_g, 1, &seed);
    pack_field_elems(out->t_a, KAPPA * D_RING, &seed);
    pack_field_elems(out->t_b, n_m * D_RING, &seed);
    int ch_count = nu * H_ROWS + mu + 3 + mu_p + 1;
    fe4 *ch = malloc(sizeof(fe4) * ch_count);
    hash_to_fe4("calla/ch", seed.data, seed.len, ch_count, ch);
    buf_free(&seed);
    fe4 *lam = ch;
    fe4 *xi = ch + nu * H_ROWS;
    fe4 lam_bal = ch[nu * H_ROWS + mu];
    fe4 lam_inv = ch[nu * H_ROWS + mu + 1];
    fe4 *xi_inv = ch + nu * H_ROWS + mu + 2;
    fe4 epsilon = fe4_is_zero(ch[ch_count - 1]) ? fe4_one()
                                                 : ch[ch_count - 1];

    fe4 *phi = malloc(sizeof(fe4) * BETA * layout.N);
    phi_arrays(params, &layout, lam, phi);

    int *sigmas = malloc(sizeof(int) * nu);
    for (int i = 0; i < nu; i++) sigmas[i] = entries[i].sigma;
    fe *sgn = malloc(sizeof(fe) * rows);
    fe *ent = malloc(sizeof(fe) * rows);
    fe4 ev[COLS], fp[COLS];
    public_vectors(sigmas, nu, rows, tau, theta, sgn, ent, ev, fp);

    ScCtx ctx = {mu, mu_p, rows, gamma, lam_bal, lam_inv,
                 xi, xi_inv, eta, sgn, ent, ev, fp};
    Buf transcript0;
    buf_init(&transcript0);
    buf_append_buf(&transcript0, &cm_bytes);
    pack_field_elems(out->t_a, KAPPA * D_RING, &transcript0);
    pack_field_elems(out->t_b, n_m * D_RING, &transcript0);
    out->rounds = malloc(sizeof(fe4) * mu * (DEG + 1));
    fe4 *zeta = malloc(sizeof(fe4) * mu);
    sumcheck_prove(z, layout.N, phi, &ctx, g0, gcoef, epsilon,
                   &transcript0, sigma_g, out->rounds, zeta);
    buf_free(&transcript0);
    out->y = mle_eval4(z, layout.N, zeta, mu);
    out->y_eta = mle_eval4(eta, rows, zeta, mu_p);
    fe4 g_val = g0;
    for (int i = 0; i < mu; i++)
        for (int j = 0; j < DEG; j++)
            g_val = fe4_add(g_val, fe4_mul(gcoef[i * DEG + j],
                                           fe4_pow_int(zeta[i],
                                                       j + 1)));
    out->g_val = g_val;

    Constraint constraints[N_CONSTRAINTS];
    eval_constraints(nu, rows, mu, mu_p, zeta, out->y, out->y_eta,
                     g_val, n_m, constraints);
    Buf statement;
    lnp_statement(&cm_bytes, sigma_g, out->rounds, mu, out->y,
                  out->y_eta, g_val, out->t_a, out->t_b, n_m,
                  &statement);
    int rc = lnp_prove(&par, x_wit, m_wit, rho, out->t_a, out->t_b,
                       constraints, N_CONSTRAINTS, &statement, rng,
                       &out->lnp);
    buf_free(&statement);
    constraints_free(constraints);
    lnp_params_free(&par);
    buf_free(&cm_bytes);
    layout_free(&layout);
    free(eta); free(z); free(gcoef); free(x_wit); free(m_wit);
    free(rho); free(ch); free(phi); free(sigmas); free(sgn); free(ent);
    free(zeta);
    return rc;
}

bool verify_full(const Params *params, const int *sigmas, int nu,
                 const Proof *proof) {
    if (proof->nu != nu) return false;
    fe4 gamma, tau, theta[ID_LIMBS];
    Buf cm_bytes;
    challenges_head(proof->commitments, nu, &gamma, &tau, theta,
                    &cm_bytes);
    int rows, mu_p, mu;
    layout_shape(nu, &rows, &mu_p, &mu);
    if (proof->mu != mu || proof->rows != rows) {
        buf_free(&cm_bytes);
        return false;
    }
    int n_m = m_polys(rows, mu);
    if (proof->n_m != n_m) { buf_free(&cm_bytes); return false; }

    Buf seed;
    buf_init(&seed);
    buf_append_buf(&seed, &cm_bytes);
    pack_fe4_elems(&proof->sigma_g, 1, &seed);
    pack_field_elems(proof->t_a, KAPPA * D_RING, &seed);
    pack_field_elems(proof->t_b, n_m * D_RING, &seed);
    int ch_count = nu * H_ROWS + mu + 3 + mu_p + 1;
    fe4 *ch = malloc(sizeof(fe4) * ch_count);
    hash_to_fe4("calla/ch", seed.data, seed.len, ch_count, ch);
    buf_free(&seed);
    fe4 *lam = ch;
    fe4 *xi = ch + nu * H_ROWS;
    fe4 lam_bal = ch[nu * H_ROWS + mu];
    fe4 lam_inv = ch[nu * H_ROWS + mu + 1];
    fe4 *xi_inv = ch + nu * H_ROWS + mu + 2;
    fe4 epsilon = fe4_is_zero(ch[ch_count - 1]) ? fe4_one()
                                                 : ch[ch_count - 1];

    fe4 h_claim = fe4_zero();
    for (int i = 0; i < nu * H_ROWS; i++)
        h_claim = fe4_add(h_claim,
                          fe4_scale(lam[i], proof->commitments[i]));
    fe4 u = fe4_add(h_claim, fe4_mul(epsilon, proof->sigma_g));

    Buf transcript;
    buf_init(&transcript);
    buf_append_buf(&transcript, &cm_bytes);
    pack_field_elems(proof->t_a, KAPPA * D_RING, &transcript);
    pack_field_elems(proof->t_b, n_m * D_RING, &transcript);
    pack_fe4_elems(&proof->sigma_g, 1, &transcript);
    fe4 *zeta = malloc(sizeof(fe4) * mu);
    bool ok = true;
    for (int i = 0; i < mu && ok; i++) {
        const fe4 *s = proof->rounds + i * (DEG + 1);
        if (!fe4_eq(fe4_add(s[0], s[1]), u)) {
            ok = false;
        }
        pack_fe4_elems(s, DEG + 1, &transcript);
        hash_to_fe4("calla/zeta", transcript.data, transcript.len,
                    1, &zeta[i]);
        u = interp_eval4(s, DEG + 1, zeta[i]);
    }
    buf_free(&transcript);
    if (!ok) { free(ch); free(zeta); buf_free(&cm_bytes); return false; }

    fe *sgn = malloc(sizeof(fe) * rows);
    fe *ent = malloc(sizeof(fe) * rows);
    fe4 ev[COLS], fp[COLS];
    public_vectors(sigmas, nu, rows, tau, theta, sgn, ent, ev, fp);
    fe4 *sgn4 = malloc(sizeof(fe4) * rows);
    fe4 *ent4 = malloc(sizeof(fe4) * rows);
    for (int i = 0; i < rows; i++) {
        sgn4[i] = fe4_from_fe(sgn[i]);
        ent4[i] = fe4_from_fe(ent[i]);
    }

    Entry *dummy = calloc(nu, sizeof(Entry));
    for (int i = 0; i < nu; i++) dummy[i].sigma = sigmas[i];
    Layout layout;
    layout_init(&layout, dummy, nu);
    fe4 *phi = malloc(sizeof(fe4) * BETA * layout.N);
    phi_arrays(params, &layout, lam, phi);
    fe4 phi_vals[BETA];
    for (int a = 0; a < BETA; a++)
        phi_vals[a] = mle_eval4(phi + a * layout.N, layout.N, zeta,
                                mu);
    int sel_vars = mu_p + MU_PP - KAPPA_MASK;
    fe4 prod = fe4_one();
    for (int i = 0; i < sel_vars; i++) prod = fe4_mul(prod, zeta[i]);
    fe4 sel = fe4_sub(fe4_one(), prod);
    prod = fe4_one();
    for (int i = 0; i < mu_p; i++) prod = fe4_mul(prod, zeta[i]);
    fe4 sel_prime = fe4_sub(fe4_one(), prod);
    prod = fe4_one();
    for (int i = mu_p; i < mu; i++)
        prod = fe4_mul(prod, fe4_sub(fe4_one(), zeta[i]));
    ScCtx ctx = {mu, mu_p, rows, gamma, lam_bal, lam_inv,
                 xi, xi_inv, NULL, sgn, ent, ev, fp};
    fe4 g_zeta = g_value(&ctx, proof->y, phi_vals, proof->y_eta,
                         mle_eval4(sgn4, rows, zeta, mu_p),
                         mle_eval4(ent4, rows, zeta, mu_p),
                         mle_eval4(ev, COLS, zeta + mu_p, MU_PP),
                         mle_eval4(fp, COLS, zeta + mu_p, MU_PP),
                         eq_eval4(xi, zeta, mu), sel,
                         eq_eval4(xi_inv, zeta, mu_p), sel_prime,
                         prod);
    ok = fe4_eq(fe4_add(g_zeta, fe4_mul(epsilon, proof->g_val)), u);
    layout_free(&layout);
    free(dummy); free(phi); free(sgn); free(ent);
    free(sgn4); free(ent4);
    if (!ok) { free(ch); free(zeta); buf_free(&cm_bytes); return false; }

    LNPParams par;
    setup_lnp(nu, n_m, &par);
    Constraint constraints[N_CONSTRAINTS];
    eval_constraints(nu, rows, mu, mu_p, zeta, proof->y, proof->y_eta,
                     proof->g_val, n_m, constraints);
    Buf statement;
    lnp_statement(&cm_bytes, proof->sigma_g, proof->rounds, mu,
                  proof->y, proof->y_eta, proof->g_val, proof->t_a,
                  proof->t_b, n_m, &statement);
    ok = lnp_verify(&par, proof->t_a, proof->t_b, constraints,
                    N_CONSTRAINTS, &statement, &proof->lnp);
    buf_free(&statement);
    constraints_free(constraints);
    lnp_params_free(&par);
    free(ch); free(zeta);
    buf_free(&cm_bytes);
    return ok;
}

size_t proof_size(const Proof *p) {
    size_t total = 0;
    for (int i = 0; i < p->nu; i++) total += pack_field_len(H_ROWS);
    total += pack_field_len(4 * (4 + p->mu * (DEG + 1)));
    total += pack_field_len(KAPPA * D_RING);
    total += pack_field_len(p->n_m * D_RING);
    total += lnp_proof_size(&p->lnp, p->m_w);
    return total;
}

void proof_free(Proof *p) {
    free(p->commitments);
    free(p->rounds);
    free(p->t_a);
    free(p->t_b);
    lnp_proof_free(&p->lnp);
}
