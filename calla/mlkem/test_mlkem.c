/* Variant 3 tests: official mlkem-native test vectors (derand
 * keygen/encaps/decaps from the submodule's examples/basic) and
 * CALLA 1 -> 30 outputs sealed to 30 distinct ML-KEM-768 keys:
 * each recipient opens exactly their own, forged seals reject. */
#include "seal_mlkem.h"
#include "mlkem-native/mlkem/mlkem_native.h"
#include "mlkem-native/examples/basic/expected_test_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s\n", msg); failures++; } \
} while (0)

static void test_vectors(void) {
    uint8_t pk[MLKEM768_PK_BYTES], sk[MLKEM768_SK_BYTES];
    uint8_t coins[64], ct[MLKEM768_CT_BYTES], ss[32], ss2[32];
    memcpy(coins, test_vector_d, 32);
    memcpy(coins + 32, test_vector_z, 32);
    CHECK(mlkem768_keypair_derand(pk, sk, coins) == 0, "kat keygen rc");
    CHECK(memcmp(pk, test_vector_pk, sizeof pk) == 0, "kat pk");
    CHECK(memcmp(sk, test_vector_sk, sizeof sk) == 0, "kat sk");
    CHECK(mlkem768_enc_derand(ct, ss, test_vector_pk, test_vector_m) == 0,
          "kat enc rc");
    CHECK(memcmp(ct, test_vector_ct, sizeof ct) == 0, "kat ct");
    CHECK(memcmp(ss, test_vector_ss, 32) == 0, "kat ss");
    CHECK(mlkem768_dec(ss2, test_vector_ct, test_vector_sk) == 0,
          "kat dec rc");
    CHECK(memcmp(ss2, test_vector_ss, 32) == 0, "kat dec ss");
    printf("KAT mlkem-native (derand): pk %d B, sk %d B, ct %d B\n",
           MLKEM768_PK_BYTES, MLKEM768_SK_BYTES, MLKEM768_CT_BYTES);
}

int main(void) {
    test_vectors();

    Rng rng; rng_seed(&rng, 20261219);
    Params params; params_setup(&params);
    const int n = 30;
    MlkemKey *keys = malloc(sizeof(MlkemKey) * n);
    for (int i = 0; i < n; i++)
        CHECK(mlkem_keygen(&keys[i]) == 0, "keygen");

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
    CHECK(rc == 0 && ok, "honest verify 1->30");
    printf("proof 1->30: %zu B\n", proof_size(&proof));

    uint8_t (*sealed)[MLKEM_SEAL_BYTES] =
        malloc((size_t)n * MLKEM_SEAL_BYTES);
    for (int i = 0; i < n; i++)
        CHECK(mlkem_seal_output(keys[i].pk, &entries[i + 1], seeds[i],
                                sealed[i]) == 0, "seal");

    int correct = 0, false_pos = 0;
    for (int i = 0; i < n; i++) {
        int found = -1, count = 0;
        for (int j = 0; j < n; j++) {
            uint64_t amt, ast[4]; uint8_t seed[32];
            if (mlkem_open_output(&keys[i], sealed[j], &params,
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
    printf("recipients: %d/%d only their own, %d false in %d attempts\n",
           correct, n, false_pos, n * n);
    printf("seal: %d B (ct %d + payload 92), tx 1->30 with seals: %zu B\n",
           MLKEM_SEAL_BYTES, MLKEM768_CT_BYTES,
           proof_size(&proof) + (size_t)n * MLKEM_SEAL_BYTES);

    /* Forged: ciphertext byte, payload byte, lying amount. */
    uint64_t amt, ast[4]; uint8_t seed[32];
    uint8_t bad[MLKEM_SEAL_BYTES];
    memcpy(bad, sealed[0], sizeof bad); bad[10] ^= 1;
    CHECK(!mlkem_open_output(&keys[0], bad, &params,
                             proof.commitments + H_ROWS, &amt, ast, seed),
          "forged ct rejects");
    memcpy(bad, sealed[0], sizeof bad); bad[MLKEM768_CT_BYTES + 10] ^= 1;
    CHECK(!mlkem_open_output(&keys[0], bad, &params,
                             proof.commitments + H_ROWS, &amt, ast, seed),
          "forged payload rejects");
    Entry lie = entries[1]; lie.amount += 1;
    CHECK(mlkem_seal_output(keys[0].pk, &lie, seeds[0], bad) == 0,
          "seal lie");
    CHECK(!mlkem_open_output(&keys[0], bad, &params,
                             proof.commitments + H_ROWS, &amt, ast, seed),
          "lying amount rejects");

    proof_free(&proof);
    params_free(&params);
    free(keys); free(amounts); free(seeds); free(entries);
    free(sigmas); free(sealed);
    printf(failures ? "FAILURES: %d\n" : "ALL OK\n", failures);
    return failures != 0;
}
