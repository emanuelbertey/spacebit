/* CALLA seal variant 3: official ML-KEM-768 (FIPS 203) via
 * mlkem-native (git submodule mlkem-native/, pinned). Unlike the
 * two home-grown Kyber768-parameter variants in ../kem.c, this one
 * is wire-compatible with standard ML-KEM-768: pk 1184 B,
 * ciphertext 1088 B, shared secret 32 B.
 *
 * Seal layout: ML-KEM ciphertext (1088 B) | masked payload (92 B)
 * = 1180 B, same total as variants 1-2. The payload is the same
 * opening as ../recipient.c (magic | amount | asset | blinder
 * seed | tag), masked with a SHAKE256 stream keyed by the ML-KEM
 * shared secret under our own domain labels. ML-KEM decapsulation
 * already does implicit rejection (FO inside FIPS 203), so a
 * forged ciphertext yields a pseudorandom secret and every check
 * below fails indistinguishably. */
#ifndef SEAL_MLKEM_H
#define SEAL_MLKEM_H

#include "../calla.h"

#define MLKEM768_PK_BYTES 1184
#define MLKEM768_SK_BYTES 2400
#define MLKEM768_CT_BYTES 1088
#define MLKEM_SEAL_BYTES (MLKEM768_CT_BYTES + 92)   /* 1180 */

typedef struct {
    uint8_t pk[MLKEM768_PK_BYTES];
    uint8_t sk[MLKEM768_SK_BYTES];
} MlkemKey;

/* 0 ok. Randomness from the OS via randombytes_os.c. */
int mlkem_keygen(MlkemKey *key);

/* Seal entry opening to recipient pk; entry blinder must derive
 * from seed (blinder_bits_from_seed). 0 ok. */
int mlkem_seal_output(const uint8_t pk[MLKEM768_PK_BYTES],
                      const Entry *entry, const uint8_t seed[32],
                      uint8_t out[MLKEM_SEAL_BYTES]);

/* True (and amount/asset/seed filled) iff the output is ours. */
bool mlkem_open_output(const MlkemKey *key,
                       const uint8_t sealed[MLKEM_SEAL_BYTES],
                       const Params *params,
                       const fe commitment[H_ROWS],
                       uint64_t *amount, uint64_t asset[4],
                       uint8_t seed[32]);

#endif
