/* Tests and bench: honest accept / forged reject at 1->2, 1->10,
 * 1->30 (median of 3), multi-asset 3->12, and 10 outputs sealed to
 * 10 different recipients (each recognizes only their own). */
#define _POSIX_C_SOURCE 199309L
#include "calla.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static double median3(double v[3]) {
    qsort(v, 3, sizeof(double), cmp_double);
    return v[1];
}

static void random_entry(Entry *e, int sigma, uint64_t amount,
                         const uint64_t asset[4], Rng *rng) {
    memset(e, 0, sizeof *e);
    e->sigma = sigma;
    e->amount = amount;
    memcpy(e->asset, asset, 32);
    for (int i = 0; i < M_BLIND * D_RING; i++) e->blinder[i] = rng_bit(rng);
}

/* 1 input -> n_outputs, balanced; assets > 1 => that many inputs. */
static int make_tx(Entry *entries, int n_outputs, int assets, Rng *rng) {
    int nu = 0;
    int per = n_outputs / assets;
    for (int a = 0; a < assets; a++) {
        uint64_t asset[4];
        for (int i = 0; i < 4; i++) asset[i] = rng_next(rng);
        int n_out = a < assets - 1 ? per : n_outputs - per * (assets - 1);
        uint64_t amounts[64], total = 0;
        for (int i = 0; i < n_out; i++) {
            amounts[i] = 1 + rng_below(rng, 1000000000000ULL);
            total += amounts[i];
        }
        random_entry(&entries[nu++], 0, total, asset, rng);
        for (int i = 0; i < n_out; i++)
            random_entry(&entries[nu++], 1, amounts[i], asset, rng);
    }
    return nu;
}

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s\n", msg); failures++; } \
} while (0)

int main(void) {
    Rng rng;
    rng_seed(&rng, 20261218);
    double t0 = now_s();
    Params params;
    params_setup(&params);
    printf("params setup: %.1f ms\n", (now_s() - t0) * 1000);

    /* SHAKE256 known answer: shake256("") first bytes */
    uint8_t digest[4];
    shake256((const uint8_t *)"", 0, digest, 4);
    CHECK(digest[0] == 0x46 && digest[1] == 0xb9
          && digest[2] == 0xdd && digest[3] == 0x2b, "shake256 KAT");
    printf("shake256 KAT ok\n");

    int cases[3] = {2, 10, 30};
    for (int ci = 0; ci < 3; ci++) {
        int n_out = cases[ci];
        Entry entries[64];
        int nu = make_tx(entries, n_out, 1, &rng);
        int sigmas[64];
        for (int i = 0; i < nu; i++) sigmas[i] = entries[i].sigma;
        double tp[3], tv[3];
        size_t sizes[3];
        int attempts[3];
        Proof proof;
        for (int r = 0; r < 3; r++) {
            t0 = now_s();
            int rc = prove_full(&params, entries, nu, &rng, &proof);
            tp[r] = now_s() - t0;
            CHECK(rc == 0, "prove_full rc");
            t0 = now_s();
            bool ok = verify_full(&params, sigmas, nu, &proof);
            tv[r] = now_s() - t0;
            CHECK(ok, "honest verify");
            sizes[r] = proof_size(&proof);
            attempts[r] = proof.lnp.attempts;
            if (r < 2) proof_free(&proof);
        }
        printf("1->%d: ok=1 prove=%.1fms verify=%.1fms size=%zuB "
               "attempts=%d/%d/%d\n", n_out, median3(tp) * 1000,
               median3(tv) * 1000, sizes[1], attempts[0], attempts[1],
               attempts[2]);
        if (n_out == 10) {
            fe4 saved_y = proof.y;
            proof.y.c[0] = fe_add(proof.y.c[0], 1);
            bool r_y = verify_full(&params, sigmas, nu, &proof);
            proof.y = saved_y;
            proof.lnp.z[0] += 1;
            bool r_z = verify_full(&params, sigmas, nu, &proof);
            proof.lnp.z[0] -= 1;
            proof.t_a[0] = fe_add(proof.t_a[0], 1);
            bool r_ta = verify_full(&params, sigmas, nu, &proof);
            printf("forged: y=%d z=%d t_A=%d (all must be 0)\n",
                   r_y, r_z, r_ta);
            CHECK(!r_y && !r_z && !r_ta, "forged reject");
        }
        proof_free(&proof);
    }

    /* multi-asset 3 inputs -> 12 outputs */
    {
        Entry entries[64];
        int nu = make_tx(entries, 12, 3, &rng);
        int sigmas[64];
        for (int i = 0; i < nu; i++) sigmas[i] = entries[i].sigma;
        Proof proof;
        t0 = now_s();
        int rc = prove_full(&params, entries, nu, &rng, &proof);
        double tp = now_s() - t0;
        t0 = now_s();
        bool ok = verify_full(&params, sigmas, nu, &proof);
        printf("multi-asset 3->12: ok=%d prove=%.1fms verify=%.1fms "
               "size=%zuB\n", ok, tp * 1000, (now_s() - t0) * 1000,
               proof_size(&proof));
        CHECK(rc == 0 && ok, "multi-asset");
        proof_free(&proof);
    }

    /* 10 outputs sealed to 10 different recipients */
    {
        int n = 10;
        KemKey *keys = malloc(sizeof(KemKey) * n);
        t0 = now_s();
        for (int i = 0; i < n; i++) kem_keygen(&rng, &keys[i]);
        double t_keygen = (now_s() - t0) / n;
        uint64_t asset[4];
        for (int i = 0; i < 4; i++) asset[i] = rng_next(&rng);
        uint64_t amounts[10], total = 0;
        uint8_t seeds[10][32];
        Entry entries[11];
        for (int i = 0; i < n; i++) {
            amounts[i] = 1 + rng_below(&rng, 1000000000000ULL);
            total += amounts[i];
            rng_bytes(&rng, seeds[i], 32);
        }
        random_entry(&entries[0], 0, total, asset, &rng);
        for (int i = 0; i < n; i++) {
            memset(&entries[i + 1], 0, sizeof(Entry));
            entries[i + 1].sigma = 1;
            entries[i + 1].amount = amounts[i];
            memcpy(entries[i + 1].asset, asset, 32);
            blinder_bits_from_seed(seeds[i], entries[i + 1].blinder);
        }
        int sigmas[11];
        for (int i = 0; i < 11; i++) sigmas[i] = entries[i].sigma;
        Proof proof;
        t0 = now_s();
        int rc = prove_full(&params, entries, 11, &rng, &proof);
        double tp = now_s() - t0;
        t0 = now_s();
        bool ok = verify_full(&params, sigmas, 11, &proof);
        printf("recipients proof 1->10: ok=%d prove=%.1fms "
               "verify=%.1fms size=%zuB\n", ok, tp * 1000,
               (now_s() - t0) * 1000, proof_size(&proof));
        CHECK(rc == 0 && ok, "recipients proof");

        uint8_t sealed[10][SEAL_BYTES];
        t0 = now_s();
        for (int i = 0; i < n; i++)
            seal_output(&keys[i], &entries[i + 1], seeds[i], &rng,
                        sealed[i]);
        double t_seal = (now_s() - t0) / n;

        int correct = 0;
        double scan_times[10];
        for (int i = 0; i < n; i++) {
            t0 = now_s();
            int found = -1, count = 0;
            uint64_t amt = 0;
            uint64_t ast[4];
            uint8_t seed[32];
            for (int j = 0; j < n; j++) {
                if (open_output(&keys[i], sealed[j], &params,
                                proof.commitments + (j + 1) * H_ROWS,
                                &amt, ast, seed)) {
                    found = j;
                    count++;
                    CHECK(amt == amounts[j], "recipient amount");
                    CHECK(memcmp(ast, asset, 32) == 0, "recipient asset");
                    CHECK(memcmp(seed, seeds[j], 32) == 0, "recipient seed");
                }
            }
            scan_times[i] = now_s() - t0;
            CHECK(count == 1 && found == i, "recognize exactly own");
            if (count == 1 && found == i) correct++;
        }
        qsort(scan_times, n, sizeof(double), cmp_double);
        printf("recognition: %d/%d recipients found exactly their own "
               "output and amount, 0 false positives (%d attempts)\n",
               correct, n, n * n);

        uint64_t amt;
        uint64_t ast[4];
        uint8_t seed[32], bad[SEAL_BYTES];
        memcpy(bad, sealed[0], SEAL_BYTES);
        bad[KEM_U_BYTES] ^= 0x08;            /* flip message bit 0 in v */
        bool r1 = open_output(&keys[0], bad, &params,
                              proof.commitments + H_ROWS, &amt, ast, seed);
        memcpy(bad, sealed[0], SEAL_BYTES);
        bad[KEM_CT_BYTES + 10] ^= 1;         /* tampered payload */
        bool r2 = open_output(&keys[0], bad, &params,
                              proof.commitments + H_ROWS, &amt, ast, seed);
        Entry liar = entries[1];
        liar.amount = amounts[0] + 1;
        seal_output(&keys[0], &liar, seeds[0], &rng, bad);
        bool r3 = open_output(&keys[0], bad, &params,
                              proof.commitments + H_ROWS, &amt, ast, seed);
        memcpy(bad, sealed[0], SEAL_BYTES);
        bad[10] ^= 1;                        /* tampered u */
        bool r0 = open_output(&keys[0], bad, &params,
                              proof.commitments + H_ROWS, &amt, ast, seed);
        printf("forged seals: tampered u=%d tampered v=%d "
               "tampered payload=%d lying amount=%d (all must be 0)\n",
               r0, r1, r2, r3);
        CHECK(!r0 && !r1 && !r2 && !r3, "forged seals reject");

        /* recipient 3 spends their output as input of a new tx */
        bool got = open_output(&keys[3], sealed[3], &params,
                               proof.commitments + 4 * H_ROWS,
                               &amt, ast, seed);
        CHECK(got, "recipient 3 opens");
        Entry spend[3];
        memset(spend, 0, sizeof spend);
        spend[0].sigma = 0;
        spend[0].amount = amt;
        memcpy(spend[0].asset, ast, 32);
        blinder_bits_from_seed(seed, spend[0].blinder);
        uint8_t seed_a[32], seed_b[32];
        rng_bytes(&rng, seed_a, 32);
        rng_bytes(&rng, seed_b, 32);
        spend[1].sigma = 1;
        spend[1].amount = amt / 2;
        memcpy(spend[1].asset, ast, 32);
        blinder_bits_from_seed(seed_a, spend[1].blinder);
        spend[2].sigma = 1;
        spend[2].amount = amt - amt / 2;
        memcpy(spend[2].asset, ast, 32);
        blinder_bits_from_seed(seed_b, spend[2].blinder);
        int spend_sigmas[3] = {0, 1, 1};
        Proof proof2;
        rc = prove_full(&params, spend, 3, &rng, &proof2);
        bool ok2 = verify_full(&params, spend_sigmas, 3, &proof2);
        printf("spend: recipient 3 re-spent %llu as input 1->2, "
               "verify_full=%d\n", (unsigned long long)amt, ok2);
        CHECK(rc == 0 && ok2, "spend");
        proof_free(&proof2);

        printf("sizes: pk fixed-A=%zuB sealed/output=%dB tx total=%zuB\n",
               kem_pk_bytes_of(&keys[0]), SEAL_BYTES,
               proof_size(&proof) + n * SEAL_BYTES);
        printf("times: keygen=%.2fms seal=%.2fms scan 10=%.1fms\n",
               t_keygen * 1000, t_seal * 1000, scan_times[n / 2] * 1000);
        proof_free(&proof);
        free(keys);
    }

    params_free(&params);
    printf(failures ? "FAILURES: %d\n" : "ALL OK\n", failures);
    return failures ? 1 : 0;
}
