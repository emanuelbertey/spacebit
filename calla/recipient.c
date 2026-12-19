/* Seal a CALLA output to its recipient's public key.
 * A random 32-byte secret is sealed to the recipient through
 * the FO transform (fo.c, Kyber768 parameters) and masks the
 * opening payload: magic | amount | asset | blinder seed | tag.
 * Layout: u (960 B) | v (128 B) | masked payload (92 B) = 1180 B.
 * The recipient recovers the opening, recomputes the TCom
 * commitment and compares it with the proof's. Opening runs
 * every check and returns a single bool, so a failed FO check
 * (implicit rejection), a bad tag and a wrong commitment are
 * indistinguishable to the caller. */
#include "calla.h"

#include <string.h>

#define PAYLOAD_LEN 92   /* magic 4 | amount 8 | asset 32 | seed 32 | tag 16 */

void blinder_bits_from_seed(const uint8_t seed[32],
                            uint8_t out[M_BLIND * D_RING]) {
    uint8_t input[15 + 32];
    memcpy(input, "calla/blinder|", 14);
    memcpy(input + 14, seed, 32);
    uint8_t raw[M_BLIND * D_RING / 8];
    shake256(input, 46, raw, sizeof raw);
    for (int i = 0; i < M_BLIND * D_RING; i++)
        out[i] = (raw[i / 8] >> (i % 8)) & 1;
}

static void mask_payload(const uint8_t secret[32], const uint8_t *data,
                         uint8_t *out, size_t n) {
    uint8_t input[11 + 32];
    memcpy(input, "calla/seal|", 11);
    memcpy(input + 11, secret, 32);
    uint8_t stream[PAYLOAD_LEN];
    shake256(input, 43, stream, n);
    for (size_t i = 0; i < n; i++) out[i] = data[i] ^ stream[i];
}

void seal_output(const KemKey *recipient, const Entry *entry,
                 const uint8_t seed[32], Rng *rng, uint8_t out[SEAL_BYTES]) {
    uint8_t secret[32];
    rng_bytes(rng, secret, 32);
    uint8_t body[76];
    memcpy(body, "CAL1", 4);
    for (int i = 0; i < 8; i++) body[4 + i] = entry->amount >> (8 * i);
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            body[12 + 8 * i + j] = entry->asset[i] >> (8 * j);
    memcpy(body + 44, seed, 32);
    uint8_t tag_input[10 + 32 + 76];
    memcpy(tag_input, "calla/tag|", 10);
    memcpy(tag_input + 10, secret, 32);
    memcpy(tag_input + 42, body, 76);
    uint8_t payload[PAYLOAD_LEN];
    memcpy(payload, body, 76);
    shake256(tag_input, sizeof tag_input, payload + 76, 16);
    kem_fo_seal_secret(recipient, secret, out);
    mask_payload(secret, payload, out + KEM_CT_BYTES, PAYLOAD_LEN);
}

bool open_output(const KemKey *key, const uint8_t sealed[SEAL_BYTES],
                 const Params *params, const fe commitment[H_ROWS],
                 uint64_t *amount, uint64_t asset[4], uint8_t seed[32]) {
    /* FO opening always yields a secret: the real one, or a
     * pseudorandom rejection secret if the ciphertext does not
     * re-encrypt to itself. Either way every check below runs
     * and only the combined result is returned. */
    uint8_t secret[32];
    kem_fo_open_secret(key, sealed, secret);
    uint8_t payload[PAYLOAD_LEN];
    mask_payload(secret, sealed + KEM_CT_BYTES, payload, PAYLOAD_LEN);

    uint8_t diff = 0;
    const char magic[4] = { 'C', 'A', 'L', '1' };
    for (int i = 0; i < 4; i++) diff |= payload[i] ^ (uint8_t)magic[i];
    uint8_t tag_input[10 + 32 + 76];
    memcpy(tag_input, "calla/tag|", 10);
    memcpy(tag_input + 10, secret, 32);
    memcpy(tag_input + 42, payload, 76);
    uint8_t expect[16];
    shake256(tag_input, sizeof tag_input, expect, 16);
    for (int i = 0; i < 16; i++) diff |= expect[i] ^ payload[76 + i];

    uint64_t amt = 0;
    for (int i = 0; i < 8; i++) amt |= (uint64_t)payload[4 + i] << (8 * i);
    uint64_t ast[4] = {0};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            ast[i] |= (uint64_t)payload[12 + 8 * i + j] << (8 * j);
    Entry entry;
    memset(&entry, 0, sizeof entry);
    entry.sigma = 1;
    entry.amount = amt;
    memcpy(entry.asset, ast, 32);
    blinder_bits_from_seed(payload + 44, entry.blinder);
    fe cm[H_ROWS];
    tcom(params, &entry, cm);
    for (int i = 0; i < H_ROWS; i++) diff |= cm[i] != commitment[i];

    if (diff != 0) return false;
    *amount = amt;
    memcpy(asset, ast, 32);
    memcpy(seed, payload + 44, 32);
    return true;
}
