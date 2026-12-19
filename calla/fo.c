/* Fujisaki-Okamoto transform over the raw MLWE PKE (kem.c),
 * Kyber768 parameters. Sealing a 32-byte secret:
 *   coins = SHAKE256("calla/fo-coins|" | secret | H(pk))
 *   ct    = PKE-encrypt(pk, secret, coins)     (u | v, 1088 B)
 * Opening decrypts to secret', re-derives the coins from
 * (secret', H(pk)), re-encrypts and compares the whole
 * ciphertext. On any mismatch it does NOT signal an error:
 * it returns a pseudorandom secret derived from the private
 * key and the ciphertext (implicit rejection), so the caller
 * cannot tell which step failed. H(pk) is SHAKE256 of the
 * serialized public key (1152 B fixed-A, 1184 B with rho),
 * so the two variants never share coins.
 *
 * This mirrors the FO structure of ML-KEM (FIPS 203) but is
 * not wire-compatible with it: the matrix A, the coin layout
 * and the hash domains are this project's own. No audit and
 * no constant-time guarantee is claimed; the compare/select
 * below is written without data-dependent branches as a
 * best effort. */
#include "calla.h"

#include <string.h>

static void pk_hash(const KemKey *key, uint8_t out[32]) {
    uint8_t pk_bytes[KEM_K * KEM_N * 12 / 8 + 32];  /* up to 1184 B */
    size_t pk_len = kem_pk_bytes_of(key);
    kem_pk_serialize(key, pk_bytes);
    uint8_t input[14 + sizeof pk_bytes];
    memcpy(input, "calla/fo-pkh|", 14);
    memcpy(input + 14, pk_bytes, pk_len);
    shake256(input, 14 + pk_len, out, 32);
}

static void derive_coins(const KemKey *key, const uint8_t secret[32],
                         uint8_t coins[KEM_COINS_BYTES]) {
    uint8_t hpk[32];
    pk_hash(key, hpk);
    uint8_t input[16 + 32 + 32];
    memcpy(input, "calla/fo-coins|", 16);
    memcpy(input + 16, secret, 32);
    memcpy(input + 48, hpk, 32);
    shake256(input, sizeof input, coins, KEM_COINS_BYTES);
}

/* Implicit-rejection secret: SHAKE256(z | ct), where z is
 * derived from the private key (in ML-KEM z is a random value
 * stored in the decapsulation key; deriving it from sk here
 * keeps KemKey unchanged and is pseudorandom to anyone who
 * does not hold sk). */
static void rejection_secret(const KemKey *key,
                             const uint8_t ct[KEM_CT_BYTES],
                             uint8_t out[32]) {
    uint8_t sk_bytes[KEM_K * KEM_N * 4];
    for (int i = 0; i < KEM_K; i++)
        for (int k = 0; k < KEM_N; k++) {
            uint32_t v = (uint32_t)key->sk[i][k];
            uint8_t *dst = sk_bytes + (i * KEM_N + k) * 4;
            dst[0] = v; dst[1] = v >> 8; dst[2] = v >> 16; dst[3] = v >> 24;
        }
    uint8_t z[32];
    uint8_t z_input[12 + sizeof sk_bytes];
    memcpy(z_input, "calla/fo-z|", 12);
    memcpy(z_input + 12, sk_bytes, sizeof sk_bytes);
    shake256(z_input, sizeof z_input, z, 32);

    uint8_t input[14 + 32 + KEM_CT_BYTES];
    memcpy(input, "calla/fo-rej|", 14);
    memcpy(input + 14, z, 32);
    memcpy(input + 46, ct, KEM_CT_BYTES);
    shake256(input, sizeof input, out, 32);
}

void kem_fo_seal_secret(const KemKey *recipient,
                        const uint8_t secret[32],
                        uint8_t ct[KEM_CT_BYTES]) {
    uint8_t coins[KEM_COINS_BYTES];
    derive_coins(recipient, secret, coins);
    kem_encrypt_coins(recipient, secret, coins,
                      ct, ct + KEM_U_BYTES);
}

void kem_fo_open_secret(const KemKey *key,
                        const uint8_t ct[KEM_CT_BYTES],
                        uint8_t secret[32]) {
    uint8_t recovered[32];
    kem_decrypt(key, ct, ct + KEM_U_BYTES, recovered);
    uint8_t coins[KEM_COINS_BYTES];
    derive_coins(key, recovered, coins);
    uint8_t ct2[KEM_CT_BYTES];
    kem_encrypt_coins(key, recovered, coins, ct2, ct2 + KEM_U_BYTES);

    /* Compare the full ciphertext; select recovered vs
     * rejection secret without a data-dependent branch. */
    uint8_t diff = 0;
    for (int i = 0; i < KEM_CT_BYTES; i++) diff |= ct[i] ^ ct2[i];
    uint8_t rejected[32];
    rejection_secret(key, ct, rejected);
    uint8_t mask = (uint8_t)(-(int8_t)((diff | (uint8_t)-diff) >> 7));
    /* mask = 0xFF if diff != 0 (reject), 0x00 if equal */
    for (int i = 0; i < 32; i++)
        secret[i] = (uint8_t)((recovered[i] & ~mask)
                              | (rejected[i] & mask));
}
