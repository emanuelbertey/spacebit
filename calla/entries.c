/* Entries, truncated commitment TCom, quotients (entries.py). */
#include "calla.h"

#include <stdlib.h>
#include <string.h>

void params_setup(Params *p) {
    p->V = malloc(sizeof(fe) * H_ROWS * TCOM_BITS);
    const char *seed = "CALLA-py V v1";
    shake_ints((const uint8_t *)seed, strlen(seed),
               H_ROWS * TCOM_BITS, Q, p->V);
}
void params_free(Params *p) { free(p->V); p->V = NULL; }

void entry_amt_limbs(const Entry *e, uint8_t out[AMT_LIMBS]) {
    for (int j = 0; j < AMT_LIMBS; j++)
        out[j] = (e->amount >> (ELL * j)) & (BETA - 1);
}
void entry_id_limbs(const Entry *e, uint8_t out[ID_LIMBS]) {
    for (int j = 0; j < ID_LIMBS; j++) {
        int bit = ELL * j;
        out[j] = (e->asset[bit / 64] >> (bit % 64)) & (BETA - 1);
    }
}
void entry_blind_limbs(const Entry *e, uint8_t out[BLIND_LIMBS]) {
    for (int j = 0; j < BLIND_LIMBS; j++) {
        int v = 0;
        for (int t = 0; t < ELL; t++) v |= e->blinder[ELL * j + t] << t;
        out[j] = v;
    }
}

/* TCom input bits: amount 64 | asset 256 | blinder 768. */
static int tcom_bit(const Entry *e, int i) {
    if (i < 64) return (e->amount >> i) & 1;
    if (i < 320) return (e->asset[(i - 64) / 64] >> ((i - 64) % 64)) & 1;
    return e->blinder[i - 320];
}

void tcom(const Params *p, const Entry *e, fe out[H_ROWS]) {
    for (int h = 0; h < H_ROWS; h++) {
        const fe *row = p->V + h * TCOM_BITS;
        unsigned __int128 s = 0;
        for (int i = 0; i < TCOM_BITS; i++)
            if (tcom_bit(e, i)) s += row[i];
        out[h] = (fe)(s % Q);
    }
}

int compute_quotients(Entry *entries, int nu) {
    /* Per asset: signed digit sums S_j, W_j = (W_{j-1} + S_j)/BETA,
     * then greedy decomposition of W_j into signed quotient limbs. */
    uint8_t *done = calloc(nu, 1);
    for (int start = 0; start < nu; start++) {
        if (done[start]) continue;
        int idxs[512], nidx = 0;
        for (int i = start; i < nu; i++) {
            if (memcmp(entries[i].asset, entries[start].asset, 32) == 0) {
                idxs[nidx++] = i;
                done[i] = 1;
            }
        }
        int64_t S[AMT_LIMBS] = {0};
        for (int k = 0; k < nidx; k++) {
            Entry *e = &entries[idxs[k]];
            int64_t s = e->sigma == 0 ? 1 : -1;
            uint8_t limbs[AMT_LIMBS];
            entry_amt_limbs(e, limbs);
            for (int j = 0; j < AMT_LIMBS; j++) S[j] += s * limbs[j];
            memset(e->quotient, 0, QUO_LIMBS);
        }
        int64_t W[QUO_LIMBS];
        int64_t wprev = 0;
        for (int j = 0; j < QUO_LIMBS; j++) {
            int64_t num = wprev + S[j];
            if (num % BETA != 0) { free(done); return -1; }
            W[j] = num / BETA;
            wprev = W[j];
        }
        if (wprev + S[AMT_LIMBS - 1] != 0) { free(done); return -1; }
        for (int j = 0; j < QUO_LIMBS; j++) {
            int64_t rest = W[j];
            for (int k = 0; k < nidx; k++) {
                Entry *e = &entries[idxs[k]];
                int64_t s = e->sigma == 0 ? 1 : -1;
                int64_t take = 0;
                if (s > 0 && rest > 0)
                    take = rest < BETA - 1 ? rest : BETA - 1;
                else if (s < 0 && rest < 0)
                    take = -rest < BETA - 1 ? -rest : BETA - 1;
                e->quotient[j] = (uint8_t)take;
                rest -= s * take;
            }
            if (rest != 0) { free(done); return -1; }
        }
    }
    free(done);
    return 0;
}
