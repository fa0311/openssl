/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_EDINMU_LOCAL_H
#define OSSL_CRYPTO_EDINMU_LOCAL_H
#pragma once

#include <stddef.h>

/*
 * The curve is x^2 + y^2 = 1 + d x^2 y^2 over GF(p). All numbers are decimal
 * strings; d may be negative.
 */
struct edinmu_params_st {
    const char *alg; /* algorithm name */
    const char *dom; /* the leading string of dom(), at most 64 octets */
    size_t keylen; /* octets in a key, half the octets in a signature */
    int top_bit; /* the bit that is always set in a secret scalar */
    int cofactor_bits; /* log2 of the cofactor */
    int bits; /* size of p in bits */
    int secbits;
    const char *p;
    const char *d;
    const char *order; /* prime order of the base point */
    const char *base_x;
    const char *base_y;
};

#endif
