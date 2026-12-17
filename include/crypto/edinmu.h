/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * EdDSA over Edwards curves x^2 + y^2 = 1 + d x^2 y^2 whose field primes
 * 2^x + y or 2^x - y read as numbers from the "inmu" meme when x and y are
 * written next to each other, e.g. Ed11451419194545 lives over
 * GF(2^114 + 51419194545). An algorithm is named after its prime the way
 * Ed25519 is.
 *
 * The scheme follows the generic EdDSA construction of RFC 8032 in the same
 * way Ed448 does (SHAKE256 as the hash, a "dom" prefix that carries the
 * context string).
 *
 * The arithmetic is written on top of BIGNUM and is NOT constant time, and
 * several of the curves are far too small to be secure.
 * This is a toy: do not protect anything of value with it.
 */

#ifndef OSSL_CRYPTO_EDINMU_H
#define OSSL_CRYPTO_EDINMU_H
#pragma once

#include <openssl/e_os2.h>
#include <openssl/bio.h>
#include <openssl/core.h>
#include "crypto/types.h"

#ifndef OPENSSL_NO_EDINMU

/* Large enough for the Ed448 instance that the internal test uses */
#define EDINMU_MAX_KEYLEN 57
#define EDINMU_MAX_SIGLEN (2 * EDINMU_MAX_KEYLEN)
#define EDINMU_MAX_CONTEXT_STRING_LEN 255

typedef struct edinmu_params_st EDINMU_PARAMS;
typedef struct edinmu_key_st EDINMU_KEY;

__owur const EDINMU_PARAMS *ossl_edinmu_params_get(const char *alg);

__owur EDINMU_KEY *ossl_edinmu_key_new(OSSL_LIB_CTX *libctx, const char *propq,
    const char *alg);
void ossl_edinmu_key_free(EDINMU_KEY *key);
__owur EDINMU_KEY *ossl_edinmu_key_dup(const EDINMU_KEY *src, int selection);
__owur int ossl_edinmu_key_equal(const EDINMU_KEY *key1, const EDINMU_KEY *key2,
    int selection);
__owur int ossl_edinmu_key_has(const EDINMU_KEY *key, int selection);
__owur int ossl_edinmu_key_pairwise_check(const EDINMU_KEY *key);
__owur int ossl_edinmu_key_fromdata(EDINMU_KEY *key, const OSSL_PARAM *pub,
    const OSSL_PARAM *priv, int include_priv);
__owur int ossl_edinmu_generate_key(EDINMU_KEY *key);
__owur int ossl_edinmu_key_to_text(BIO *out, const EDINMU_KEY *key, int selection);

__owur OSSL_LIB_CTX *ossl_edinmu_key_get0_libctx(const EDINMU_KEY *key);
__owur const uint8_t *ossl_edinmu_key_get_pub(const EDINMU_KEY *key);
__owur const uint8_t *ossl_edinmu_key_get_priv(const EDINMU_KEY *key);
__owur size_t ossl_edinmu_key_get_len(const EDINMU_KEY *key);
__owur size_t ossl_edinmu_key_get_sig_len(const EDINMU_KEY *key);
__owur int ossl_edinmu_key_get_bits(const EDINMU_KEY *key);
__owur int ossl_edinmu_key_get_security_bits(const EDINMU_KEY *key);
__owur const char *ossl_edinmu_key_get_name(const EDINMU_KEY *key);
__owur int ossl_edinmu_key_type_matches(const EDINMU_KEY *key, const char *alg);
__owur int ossl_edinmu_set_pub(EDINMU_KEY *key, const uint8_t *pub, size_t len);
__owur int ossl_edinmu_set_priv(EDINMU_KEY *key, const uint8_t *priv, size_t len);

__owur int ossl_edinmu_sign(const EDINMU_KEY *key,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *context, size_t context_len,
    uint8_t *sig, size_t *sig_len, size_t sig_size);
__owur int ossl_edinmu_verify(const EDINMU_KEY *key,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *context, size_t context_len,
    const uint8_t *sig, size_t sig_len);

#endif /* OPENSSL_NO_EDINMU */
#endif
