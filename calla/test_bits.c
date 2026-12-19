/* Bits promedio por salida/coeficiente y destinatarios a 2/10/30. */
#define _POSIX_C_SOURCE 199309L
#include "calla.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s\n", msg); failures++; } \
} while (0)

int main(void) {
    Rng rng; rng_seed(&rng, 20261218);
    Params params; params_setup(&params);
    int cases[3] = {2, 10, 30};
    /* Both seal variants: fixed shared A and per-key rho. */
    for (int vi = 0; vi < 2; vi++) {
    KemVariant variant = vi ? KEM_STANDARD_RHO : KEM_FIXED_A;
    size_t prev_size = 0; int prev_n = 0;
    for (int ci = 0; ci < 3; ci++) {
        int n = cases[ci];
        KemKey *keys = malloc(sizeof(KemKey) * n);
        for (int i = 0; i < n; i++) kem_keygen_variant(&rng, &keys[i], variant);
        uint64_t asset[4];
        for (int i = 0; i < 4; i++) asset[i] = rng_next(&rng);
        uint64_t *amounts = malloc(sizeof(uint64_t) * n);
        uint8_t (*seeds)[32] = malloc(32 * n);
        uint64_t total = 0;
        Entry *entries = calloc(n + 1, sizeof(Entry));
        for (int i = 0; i < n; i++) {
            amounts[i] = 1 + rng_below(&rng, 1000000000000ULL);
            total += amounts[i];
            rng_bytes(&rng, seeds[i], 32);
        }
        entries[0].sigma = 0; entries[0].amount = total;
        memcpy(entries[0].asset, asset, 32);
        for (int i = 0; i < M_BLIND * D_RING; i++)
            entries[0].blinder[i] = rng_bit(&rng);
        for (int i = 0; i < n; i++) {
            entries[i + 1].sigma = 1; entries[i + 1].amount = amounts[i];
            memcpy(entries[i + 1].asset, asset, 32);
            blinder_bits_from_seed(seeds[i], entries[i + 1].blinder);
        }
        int *sigmas = malloc(sizeof(int) * (n + 1));
        for (int i = 0; i <= n; i++) sigmas[i] = entries[i].sigma;
        Proof proof;
        int rc = prove_full(&params, entries, n + 1, &rng, &proof);
        bool ok = verify_full(&params, sigmas, n + 1, &proof);
        CHECK(rc == 0 && ok, "honest verify");

        uint8_t (*sealed)[SEAL_BYTES] = malloc((size_t)n * SEAL_BYTES);
        for (int i = 0; i < n; i++)
            seal_output(&keys[i], &entries[i + 1], seeds[i], &rng, sealed[i]);

        int correct = 0, false_pos = 0;
        for (int i = 0; i < n; i++) {
            int found = -1, count = 0;
            for (int j = 0; j < n; j++) {
                uint64_t amt, ast[4]; uint8_t seed[32];
                if (open_output(&keys[i], sealed[j], &params,
                                proof.commitments + (j + 1) * H_ROWS,
                                &amt, ast, seed)) {
                    count++; found = j;
                    CHECK(amt == amounts[j], "amount matches");
                    if (j != i) false_pos++;
                }
            }
            if (count == 1 && found == i) correct++;
        }
        CHECK(correct == n && false_pos == 0, "recipients exact");

        /* forjadas: prueba y sello */
        fe4 sy = proof.y; proof.y.c[0] = fe_add(proof.y.c[0], 1);
        bool r_y = verify_full(&params, sigmas, n + 1, &proof);
        proof.y = sy;
        uint8_t bad[SEAL_BYTES]; memcpy(bad, sealed[0], SEAL_BYTES);
        bad[KEM_CT_BYTES + 10] ^= 1;
        uint64_t amt, ast[4]; uint8_t seed[32];
        bool r_seal = open_output(&keys[0], bad, &params,
                                  proof.commitments + H_ROWS, &amt, ast, seed);
        Entry liar = entries[1]; liar.amount = amounts[0] + 1;
        seal_output(&keys[0], &liar, seeds[0], &rng, bad);
        bool r_liar = open_output(&keys[0], bad, &params,
                                  proof.commitments + H_ROWS, &amt, ast, seed);
        CHECK(!r_y && !r_seal && !r_liar, "forged reject");

        size_t psz = proof_size(&proof);
        size_t txsz = psz + (size_t)n * SEAL_BYTES;
        long field_coeffs = (long)proof.nu * H_ROWS
            + 4 * (4 + proof.mu * (DEG + 1)) + KAPPA * D_RING
            + (long)proof.n_m * D_RING
            + 2L * K_PADS * D_RING + D_RING;
        long small_coeffs = (long)proof.m_w * D_RING + R_RHO * D_RING + 65;
        long coeffs = field_coeffs + small_coeffs;
        size_t zbytes = pack_small_len(proof.lnp.z, proof.m_w * D_RING)
                      + pack_small_len(proof.lnp.z_rho, R_RHO * D_RING);
        printf("variant=%s pk=%zuB 1->%d ok=%d recipients=%d/%d "
               "false=%d/%d forged_y=%d forged_seal=%d "
               "forged_liar=%d\n",
               vi ? "standard-rho" : "fixed-A",
               kem_pk_bytes_of(&keys[0]), n, ok, correct, n,
               false_pos, n * n, r_y, r_seal, r_liar);
        printf("  proof=%zuB tx_with_seals=%zuB seal=%dB\n",
               psz, txsz, SEAL_BYTES);
        printf("  bits/output proof=%.0f tx=%.0f",
               psz * 8.0 / n, txsz * 8.0 / n);
        if (prev_n)
            printf(" incremental=%.0f bits/output",
                   (psz - prev_size) * 8.0 / (n - prev_n));
        printf("\n  coeffs=%ld (field=%ld small=%ld) bits/coeff=%.2f "
               "z_bits/coeff=%.2f (z=%zuB, %ld coeffs)\n",
               coeffs, field_coeffs, small_coeffs, psz * 8.0 / coeffs,
               zbytes * 8.0 / (small_coeffs - 65), zbytes, small_coeffs - 65);
        prev_size = psz; prev_n = n;
        proof_free(&proof);
        free(keys); free(amounts); free(seeds); free(entries);
        free(sigmas); free(sealed);
    }
    }
    params_free(&params);
    printf(failures ? "FAILURES: %d\n" : "ALL OK\n", failures);
    return failures ? 1 : 0;
}
