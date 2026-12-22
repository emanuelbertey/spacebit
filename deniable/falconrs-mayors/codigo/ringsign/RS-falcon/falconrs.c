#include "falconrs.h"
#include "gauss_sample.h"
#include "inner.h"
#include "stdio.h"


static inline uint8_t *
align_u64(void *tmp)
{
	uint8_t *atmp;
	unsigned off;

	atmp = tmp;
	off = (uintptr_t)atmp & 7u;
	if (off != 0) {
		atmp += 8u - off;
	}
	return atmp;
}

static inline uint8_t *
align_u16(void *tmp)
{
	uint8_t *atmp;

	atmp = tmp;
	if (((uintptr_t)atmp & 1u) != 0) {
		atmp ++;
	}
	return atmp;
}

/* see falcon.h */
int falconrs_sign_dyn(shake256_context *rng,
                    void *sig, size_t *sig_len,
                    const void *privkey, size_t privkey_len,
                	const void *pubkey2, size_t pubkey2_len,
                    const void *data, size_t data_len,
                    void *tmp, size_t tmp_len, int revkeys)
{
    shake256_context hd;
    uint8_t nonce[40];
    int r;

    r = falcon_sign_start(rng, nonce, &hd);
    if (r != 0)
    {
        return r;
    }
    shake256_inject(&hd, data, data_len);
    return falconrs_sign_dyn_finish(rng, sig, sig_len,
                                    privkey, privkey_len, pubkey2, pubkey2_len, &hd, nonce, tmp, tmp_len, revkeys);
}


/* see falcon.h */
int
falconrs_sign_dyn_finish(shake256_context *rng,
	void *sig, size_t *sig_len,
	const void *privkey, size_t privkey_len,
    const void *pubkey2, size_t pubkey2_len,
	shake256_context *hash_data, const void *nonce,
	void *tmp, size_t tmp_len, int revkeys)
{
	unsigned logn;
	const uint8_t *sk;
	uint8_t *es;
	int8_t *f, *g, *F, *G;
	uint16_t *hm;
	int16_t *sv;
	uint16_t *h; // public key 2
	int16_t *ui; // second party contribution
	uint8_t *atmp;
	size_t u, v, n, es_len;
	unsigned oldcw;
	inner_shake256_context sav_hash_data;

	/*
	 * Get degree from private key header byte, and check
	 * parameters.
	 */
	if (privkey_len == 0) {
		return FALCON_ERR_FORMAT;
	}
	sk = privkey;
	if ((sk[0] & 0xF0) != 0x50) {
		return FALCON_ERR_FORMAT;
	}
	logn = sk[0] & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if (privkey_len != FALCON_PRIVKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}
	if (tmp_len < FALCON_TMPSIZE_RS_SIGNDYN(logn)) {
		return FALCON_ERR_SIZE;
	}
	es_len = *sig_len;
	if (es_len < 41) {
		return FALCON_ERR_SIZE;
	}
	if (*sig_len < FALCON_SIG_PADDED_SIZE(logn)) {
		return FALCON_ERR_SIZE;
	}

	/*
	 * Decode private key elements, and complete private key.
	 */
	n = (size_t)1 << logn;
	f = (int8_t *)tmp;
	g = f + n;
	F = g + n;
	G = F + n;
	hm = (uint16_t *)(G + n);
	sv = (int16_t *)hm;

	h = (uint16_t *)align_u16(hm + n);
	ui = (int16_t *)(h + n);
	atmp = align_u64(ui + n);

	u = 1;
	v = Zf(trim_i8_decode)(f, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(g, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(F, logn, Zf(max_FG_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	if (u != privkey_len) {
		return FALCON_ERR_FORMAT;
	}
	if (!Zf(complete_private)(G, f, g, F, logn, atmp)) {
		return FALCON_ERR_FORMAT;
	}

    /**
     * Decode public key.
     */
    const uint8_t *pk;

    if (pubkey2_len == 0)
    {
        return FALCON_ERR_FORMAT;
    }
	pk = pubkey2;
	if ((pk[0] & 0xF0) != 0x00) {
		return FALCON_ERR_FORMAT;
	}
    if ((pk[0] & 0x0F) != logn) {
        return FALCON_ERR_FORMAT;
    }
	if (pubkey2_len != FALCON_PUBKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}


	/*
	 * Decode public key.
	 */
	if (Zf(modq_decode)(h, logn, pk + 1, pubkey2_len - 1)
		!= pubkey2_len - 1)
	{
		return FALCON_ERR_FORMAT;
	}
	Zf(to_ntt_monty)(h, logn);

	/*
	 * Hash message to a point.
	 */
	shake256_flip(hash_data);
	sav_hash_data = *(inner_shake256_context *)hash_data;

	/*
	 * Compute and encode signature.
	 */
	for (;;) {
		/*
		 * Hash message to a point. We must redo it when looping
		 * (in case of a padded signature format and a failed
		 * attempt due to an oversized compressed signature), because
		 * we overwrite the hash output with the signature (in order
		 * to save some RAM).
		 */
		*(inner_shake256_context *)hash_data = sav_hash_data;
		Zf(hash_to_point_vartime)(
			(inner_shake256_context *)hash_data,
			hm, logn);

        /**
         * Contribution from party 2.
         */
        prng p;
        Zf(prng_init)(&p, (inner_shake256_context *) rng);

        Zf(sample_gauss_vector)(ui, n, &p);
		// Compute squared norm ui
		uint32_t sqn, ng;
		sqn = 0;
		ng = 0;
		for (u = 0; u < n; u++)
		{
			int32_t z;

			z = ui[u];
			sqn += (uint32_t)(z * z);
			ng |= sqn;
		}
		sqn |= -(ng >> 31);

		Zf(compute_target_rs)(hm, ui,
			h, logn, atmp);

		oldcw = set_fpu_cw(2);
		Zf(sign_dyn)(sv, (inner_shake256_context *)rng,
			f, g, F, G, hm, logn, sqn, atmp);
		set_fpu_cw(oldcw);
		es = sig;
		es_len = *sig_len;
		memcpy(es + 1, nonce, 40);
		u = 41;

		size_t tu; size_t v2;
		es[0] = 0x30 + logn;
		tu = FALCON_RS_SIG_PADDED_SIZE(logn);
		v = Zf(comp_encode)(es + u, tu - u, revkeys ? ui : sv, logn);
		if (v == 0) {
			/*
				* Signature does not fit, loop.
				*/
			continue;
		}
		v2 = Zf(comp_encode)(es + u + v, tu - u - v, revkeys ? sv : ui, logn);
		if (v2 == 0) {
			/*
				* Signature does not fit, loop.
				*/
			continue;
		}
		if (u + v + v2 < tu) {
			memset(es + u + v + v2, 0, tu - (u + v + v2));
			v = tu - u;
		}

		*sig_len = u + v;
		return 0;
	}
}

/* see falcon.h */
int falconrs_verify_start(shake256_context *hash_data,
						const void *sig, size_t sig_len)
{
	if (sig_len < 41)
	{
		return FALCON_ERR_FORMAT;
	}
	shake256_init(hash_data);
	shake256_inject(hash_data, (const uint8_t *)sig + 1, 40);
	return 0;
}

/* see falcon.h */
int falconrs_verify_finish(const void *sig, size_t sig_len,
						 const void *pubkey, const void *pubkey2, size_t pubkey_len,
						 shake256_context *hash_data,
						 void *tmp, size_t tmp_len)
{
	unsigned logn;
	uint8_t *atmp;
	const uint8_t *pk1, *pk2, *es;
	size_t u, v, n;
	uint16_t *h1, *h2, *hm;
	int16_t *s2, *s3;

	/*
	 * Get Falcon degree from public key; verify consistency with
	 * signature value, and check parameters.
	 */
	if (sig_len < 41 || pubkey_len == 0)
	{
		return FALCON_ERR_FORMAT;
	}
	es = sig;
	pk1 = pubkey;
	pk2 = pubkey2;
	if ((pk1[0] & 0xF0) != 0x00 || (pk2[0] & 0xF0) != 0x00)
	{
		return FALCON_ERR_FORMAT;
	}
	logn = pk1[0] & 0x0F;
	if (logn < 1 || logn > 10 || logn != (pk2[0] & 0x0F))
	{
		return FALCON_ERR_FORMAT;
	}
	if ((es[0] & 0x0F) != logn)
	{
		return FALCON_ERR_BADSIG;
	}
	if ((es[0] & 0xF0) != 0x30)
	{
		return FALCON_ERR_FORMAT;
	}
	if (sig_len != FALCON_RS_SIG_PADDED_SIZE(logn))
	{
		return FALCON_ERR_FORMAT;
	}

	if (pubkey_len != FALCON_PUBKEY_SIZE(logn))
	{
		return FALCON_ERR_FORMAT;
	}
	if (tmp_len < FALCON_TMPSIZE_VERIFY(logn))
	{
		return FALCON_ERR_SIZE;
	}

	n = (size_t)1 << logn;
	h1 = (uint16_t *)align_u16(tmp);
	h2 = h1 + n;
	hm = h2 + n;
	s2 = (int16_t *)(hm + n);
	s3 = s2 + n;
	atmp = (uint8_t *)(s3 + n);

	/*
	 * Decode public keys.
	 */
	if (Zf(modq_decode)(h1, logn, pk1 + 1, pubkey_len - 1) != pubkey_len - 1)
	{
		return FALCON_ERR_FORMAT;
	}
	if (Zf(modq_decode)(h2, logn, pk2 + 1, pubkey_len - 1) != pubkey_len - 1)
	{
		return FALCON_ERR_FORMAT;
	}

	/*
	 * Decode signature value.
	 */
	u = 41;
	v = Zf(comp_decode)(s2, logn, es + u, sig_len - u);
	if (v == 0)
	{
		return FALCON_ERR_FORMAT;
	}

	// second component
	v += Zf(comp_decode)(s3, logn, es + u + v, sig_len - u - v);
	if ((u + v) != sig_len)
	{
		/*
		 * Extra bytes of value 0 are tolerated only for the
		 * "padded" format.
		 */
		while (u + v < sig_len)
		{
			if (es[u + v] != 0)
			{
				return FALCON_ERR_FORMAT;
			}
			v++;
		}
	}

	/*
	 * Hash message to point.
	 */
	shake256_flip(hash_data);
	Zf(hash_to_point_vartime)(
		(inner_shake256_context *)hash_data, hm, logn);

	/*
	 * Verify signature.
	 */
	Zf(to_ntt_monty)(h1, logn);
	Zf(to_ntt_monty)(h2, logn);

	if (!Zf(verify_raw_rs)(hm, s2, s3, h1, h2, logn, atmp))
	{
		return FALCON_ERR_BADSIG;
	}
	return 0;
}

/* see falcon.h */
int falconrs_verify(const void *sig, size_t sig_len,
				  const void *pubkey, const void *pubkey2, size_t pubkey_len,
				  const void *data, size_t data_len,
				  void *tmp, size_t tmp_len)
{
	shake256_context hd;
	int r;

	r = falconrs_verify_start(&hd, sig, sig_len);
	if (r < 0)
	{
		return r;
	}
	shake256_inject(&hd, data, data_len);
	return falconrs_verify_finish(sig, sig_len,
								pubkey, pubkey2, pubkey_len, &hd, tmp, tmp_len);
}
