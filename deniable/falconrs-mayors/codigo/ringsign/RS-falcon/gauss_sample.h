//  gauss_sample.h
//  Copyright (c) 2023 Sparrow KEM Team. See LICENSE.

//  === Sparrow KEM scheme -- Samplers and XOF functions

#ifndef _GAUSS_SAMPLE_H_
#define _GAUSS_SAMPLE_H_

#include <stdint.h>
#include <stddef.h>

#include "inner.h"


#ifdef __cplusplus
extern "C"
{
#endif
    void Zf(sample_gauss_vector)(int16_t *vec, size_t size, prng *p);

#ifdef __cplusplus
}
#endif

//  _XOF_SAMPLE_H_
#endif
