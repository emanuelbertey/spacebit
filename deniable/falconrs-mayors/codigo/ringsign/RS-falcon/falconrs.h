/*
 * External Falcon API.
 *
 * ==========================(LICENSE BEGIN)============================
 *
 * Copyright (c) 2025-  Guilhem Niot <guilhem@gniot.fr>
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * ===========================(LICENSE END)=============================
 *
 * @author   Guilhem Niot <guilhem@gniot.fr>
 */

#ifndef FALCONRS_H__
#define FALCONRS_H__

#include <stddef.h>
#include <stdint.h>

#include "falcon.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Signs the provided data using the private key and an optional second public key.
 *
 * Parameters:
 *   rng         - Initialized SHAKE256 context for randomness.
 *   sig         - Output buffer for the signature.
 *   sig_len     - Input: max size of sig buffer; Output: actual signature length.
 *   privkey     - Private key buffer.
 *   privkey_len - Length of the private key buffer.
 *   pubkey2     - Optional second public key buffer (can be NULL if unused).
 *   pubkey2_len - Length of the second public key buffer.
 *   data        - Data to sign.
 *   data_len    - Length of the data to sign.
 *   tmp         - Temporary buffer for internal use.
 *   tmp_len     - Length of the temporary buffer (must be sufficient).
 *   revkeys     - If nonzero, reverses key order for ring signatures.
 *
 * Returns 0 on success, negative error code on failure.
 */
int falconrs_sign_dyn(shake256_context *rng,
	void *sig, size_t *sig_len,
	const void *privkey, size_t privkey_len,
	const void *pubkey2, size_t pubkey2_len,
	const void *data, size_t data_len,
	void *tmp, size_t tmp_len, int revkeys);

/* ==================================================================== */
/*
 * Signature generation, streamed API.
 *
 * In the streamed API, the caller performs the data hashing externally.
 * An initialization function (falcon_sign_start()) is first called; it
 * generates and returns a random 40-byte nonce value; it also initializes
 * a SHAKE256 context and injects the nonce value in that context. The
 * caller must then inject the data to sign in the SHAKE256 context, and
 * finally call falcon_sign_dyn_finish() or falcon_sign_tree_finish() to
 * finalize the signature generation.
 */

/*
 * Finish a ring signature generation operation, using the private key held
 * in privkey[] (of length privkey_len bytes), and the public key of a second
 * party held in pubkey2. The hashed nonce + message is provided as the SHAKE256
 * context *hash_data, which must still be in input mode (i.e. not yet flipped to
 * output mode). That context is modified in the process.
 *
 * The nonce value (which was used at the start of the hashing process,
 * usually as part of a falcon_sign_start() call) must be provided again,
 * because it is encoded into the signature. The nonce length is 40 bytes.
 *
 * The source of randomness is the provided SHAKE256 context *rng, which
 * must have been already initialized, seeded, and set to output mode (see
 * shake256_init_prng_from_seed() and shake256_init_prng_from_system()).
 *
 * The signature is written in sig[]. The caller must set *sig_len to
 * the maximum size of sig[]; if the signature computation is
 * successful, then *sig_len will be set to the actual length of the
 * signature.
 *
 * The tmp[] buffer is used to hold temporary values. Its size tmp_len
 * MUST be at least FALCON_TMPSIZE_RS_SIGNDYN(logn) bytes.
 *
 * Returned value: 0 on success, or a negative error code.
 */
int falconrs_sign_dyn_finish(shake256_context *rng,
	void *sig, size_t *sig_len,
	const void *privkey, size_t privkey_len,
	const void *pubkey2, size_t pubkey2_len,
	shake256_context *hash_data, const void *nonce,
	void *tmp, size_t tmp_len, int revkeys);


/* ==================================================================== */
/*
 * Signature verification.
 */

/*
 * Verifies a ring signature against the provided public keys and message data.
 *
 * Parameters:
 *   sig         - Signature buffer.
 *   sig_len     - Length of the signature buffer.
 *   pubkey      - Public key buffer.
 *   pubkey2     - Second public key buffer.
 *   pubkey_len  - Length of the public key buffer.
 *   data        - Data that was signed.
 *   data_len    - Length of the data buffer.
 *   tmp         - Temporary buffer for internal use.
 *   tmp_len     - Length of the temporary buffer (must be sufficient).
 *
 * The tmp[] buffer is used to hold temporary values. Its size tmp_len
 * MUST be at least FALCON_TMPSIZE_VERIFY(logn) bytes.
 *
 * Returned value: 0 on success, or a negative error code.
 */
int falconrs_verify(const void *sig, size_t sig_len,
	const void *pubkey, const void *pubkey2, size_t pubkey_len,
	const void *data, size_t data_len,
	void *tmp, size_t tmp_len);

/*
 * Initializes a streamed ring signature verification by extracting the nonce from the
 * signature and initializing the SHAKE256 context for message hashing.
 *
 * Parameters:
 *   hash_data   - SHAKE256 context to initialize and inject nonce.
 *   sig         - Signature buffer.
 *   sig_len     - Length of the signature buffer.
 *
 * Returns 0 on success, negative error code on failure.
 */
int falconrs_verify_start(shake256_context *hash_data,
	const void *sig, size_t sig_len);

/*
 * Completes a streamed ring signature verification against the provided public keys and hashed message.
 *
 * Parameters:
 *   sig         - Signature buffer.
 *   sig_len     - Length of the signature buffer.
 *   pubkey      - Public key buffer.
 *   pubkey2     - Second public key buffer.
 *   pubkey_len  - Length of the public key buffer.
 *   hash_data   - SHAKE256 context containing hashed nonce and message (input mode).
 *   tmp         - Temporary buffer for internal use.
 *   tmp_len     - Length of the temporary buffer (must be sufficient).
 *
 * The tmp[] buffer is used to hold temporary values. Its size tmp_len
 * MUST be at least FALCON_TMPSIZE_VERIFY(logn) bytes.
 *
 * Returned value: 0 on success, or a negative error code.
 */
int falconrs_verify_finish(const void *sig, size_t sig_len,
	const void *pubkey, const void *pubkey2, size_t pubkey_len,
	shake256_context *hash_data,
	void *tmp, size_t tmp_len);

/* ==================================================================== */

#ifdef __cplusplus
}
#endif

#endif
