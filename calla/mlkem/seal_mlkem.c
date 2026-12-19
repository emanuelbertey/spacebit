/* Variant 3 seal: ML-KEM-768 encapsulation (mlkem-native) +
 * SHAKE256 mask/tag over the shared secret, same payload format
 * as ../recipient.c but with mlkem domain labels and magic CAL3
 * so seals of different variants never cross-open. */
#include "seal_mlkem.h"
#include "mlkem-native/mlkem/mlkem_native.h"

#include <string.h>

#define PAYLOAD_LEN 92   /* magic 4 | amount 8 | asset 32 | seed 32 | tag 16 */

static void mask_payload(const uint8_t secret[32], const uint8_t *data,
                         uint8_t *out, size_t n) {
    uint8_t input[17 + 32];
    memcpy(input, "calla/mlkem/seal|", 17);
    memcpy(input + 17, secret, 32);
    uint8_t stream[PAYLOAD_LEN];
    shake256(input, sizeof input, stream, n);
    for (size_t i = 0; i < n; i++) out[i] = data[i] ^ stream[i];
}

static void payload_tag(const uint8_t secret[32], const uint8_t body[76],
                        uint8_t tag[16]) {
    uint8_t input[16 + 32 + 76];
    memcpy(input, "calla/mlkem/tag|", 16);
    memcpy(input + 16, secret, 32);
    memcpy(input + 48, body, 76);
    shake256(input, sizeof input, tag, 16);
}

int mlkem_keygen(MlkemKey *key) {
    return mlkem768_keypair(key->pk, key->sk);
}

int mlkem_seal_output(const uint8_t pk[MLKEM768_PK_BYTES],
                      const Entry *entry, const uint8_t seed[32],
                      uint8_t out[MLKEM_SEAL_BYTES]) {
    uint8_t secret[32];
    if (mlkem768_enc(out, secret, pk) != 0) return -1;
    uint8_t body[76];
    memcpy(body, "CAL3", 4);
    for (int i = 0; i < 8; i++) body[4 + i] = entry->amount >> (8 * i);
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            body[12 + 8 * i + j] = entry->asset[i] >> (8 * j);
    memcpy(body + 44, seed, 32);
    uint8_t payload[PAYLOAD_LEN];
    memcpy(payload, body, 76);
    payload_tag(secret, body, payload + 76);
    mask_payload(secret, payload, out + MLKEM768_CT_BYTES, PAYLOAD_LEN);
    return 0;
}

bool mlkem_open_output(const MlkemKey *key,
                       const uint8_t sealed[MLKEM_SEAL_BYTES],
                       const Params *params,
                       const fe commitment[H_ROWS],
                       uint64_t *amount, uint64_t asset[4],
                       uint8_t seed[32]) {
    /* Decapsulation always yields a secret (implicit rejection
     * inside ML-KEM); every check runs, one bool comes out. */
    uint8_t secret[32];
    if (mlkem768_dec(secret, sealed, key->sk) != 0) return false;
    uint8_t payload[PAYLOAD_LEN];
    mask_payload(secret, sealed + MLKEM768_CT_BYTES, payload, PAYLOAD_LEN);

    uint8_t diff = 0;
    const char magic[4] = { 'C', 'A', 'L', '3' };
    for (int i = 0; i < 4; i++) diff |= payload[i] ^ (uint8_t)magic[i];
    uint8_t expect[16];
    payload_tag(secret, payload, expect);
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
