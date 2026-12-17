/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include "crypto/edinmu.h"
#include "internal/edinmu_algs.h"
#include "internal/nelem.h"
#include "testutil.h"

#define EDINMU_NAME(fn, alg, oid) alg,
static const char *algs[] = { EDINMU_ALGS(EDINMU_NAME) };

#ifndef OPENSSL_NO_ECX
/*
 * The generic code, fed with the parameters of Ed448, must be Ed448: the
 * same public key for a private key, and the same deterministic signature.
 */
static int test_matches_ed448(int idx)
{
    uint8_t priv[57], pub[57], msg[200], context[17];
    uint8_t sig1[114], sig2[114];
    size_t publen = sizeof(pub), sig1len = 0, sig2len = sizeof(sig2);
    size_t msglen = (size_t)idx * 7, contextlen = idx % 2 ? sizeof(context) : 0;
    EDINMU_KEY *key = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mdctx = NULL;
    OSSL_PARAM params[2];
    int ret = 0;

    if (!TEST_int_gt(RAND_bytes(priv, sizeof(priv)), 0)
        || !TEST_int_gt(RAND_bytes(msg, sizeof(msg)), 0)
        || !TEST_int_gt(RAND_bytes(context, sizeof(context)), 0))
        goto err;
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, contextlen);
    params[1] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(key = ossl_edinmu_key_new(NULL, NULL, "ED448-GENERIC"))
        || !TEST_true(ossl_edinmu_set_priv(key, priv, sizeof(priv)))
        || !TEST_ptr(pkey = EVP_PKEY_new_raw_private_key_ex(NULL, "ED448", NULL,
                         priv, sizeof(priv)))
        || !TEST_true(EVP_PKEY_get_raw_public_key(pkey, pub, &publen))
        || !TEST_mem_eq(ossl_edinmu_key_get_pub(key), ossl_edinmu_key_get_len(key),
            pub, publen))
        goto err;

    if (!TEST_true(ossl_edinmu_sign(key, msg, msglen, context, contextlen,
            sig1, &sig1len, sizeof(sig1)))
        || !TEST_ptr(mdctx = EVP_MD_CTX_new())
        || !TEST_true(EVP_DigestSignInit_ex(mdctx, NULL, NULL, NULL, NULL, pkey,
            params))
        || !TEST_true(EVP_DigestSign(mdctx, sig2, &sig2len, msg, msglen))
        || !TEST_mem_eq(sig1, sig1len, sig2, sig2len)
        || !TEST_true(ossl_edinmu_verify(key, msg, msglen, context, contextlen,
            sig2, sig2len)))
        goto err;

    /* A different message, context or signature must not verify */
    if (!TEST_false(ossl_edinmu_verify(key, msg, msglen + 1, context, contextlen,
            sig2, sig2len))
        || !TEST_false(ossl_edinmu_verify(key, msg, msglen, context,
            contextlen ^ 1, sig2, sig2len)))
        goto err;
    sig2[idx % sig2len] ^= 1;
    if (!TEST_false(ossl_edinmu_verify(key, msg, msglen, context, contextlen,
            sig2, sig2len)))
        goto err;
    ret = 1;
err:
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);
    ossl_edinmu_key_free(key);
    return ret;
}

#endif /* OPENSSL_NO_ECX */

static int sign(EVP_PKEY *pkey, const uint8_t *msg, size_t msglen,
    uint8_t *sig, size_t *siglen)
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    int ret = TEST_ptr(mdctx)
        && TEST_true(EVP_DigestSignInit_ex(mdctx, NULL, NULL, NULL, NULL, pkey,
            NULL))
        && TEST_true(EVP_DigestSign(mdctx, sig, siglen, msg, msglen));

    EVP_MD_CTX_free(mdctx);
    return ret;
}

static int verify(EVP_PKEY *pkey, const uint8_t *msg, size_t msglen,
    const uint8_t *sig, size_t siglen)
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    int ret = mdctx != NULL
        && EVP_DigestVerifyInit_ex(mdctx, NULL, NULL, NULL, NULL, pkey, NULL)
        && EVP_DigestVerify(mdctx, sig, siglen, msg, msglen) == 1;

    EVP_MD_CTX_free(mdctx);
    return ret;
}

/* Every curve, through the provider: generate, sign, verify, encode, decode */
static int test_sign_verify(int idx)
{
    const char *alg = algs[idx];
    static const uint8_t msg[] = "ii yo, koi yo";
    uint8_t sig[EDINMU_MAX_SIGLEN], sig2[EDINMU_MAX_SIGLEN];
    size_t siglen = sizeof(sig), sig2len = sizeof(sig2);
    EVP_PKEY *pkey = NULL, *pub = NULL, *priv = NULL, *other = NULL;
    BIO *bio = NULL;
    int ret = 0;

    if (!TEST_ptr(pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg))
        || !TEST_ptr(other = EVP_PKEY_Q_keygen(NULL, NULL, alg))
        || !TEST_true(EVP_PKEY_is_a(pkey, alg))
        || !TEST_true(sign(pkey, msg, sizeof(msg), sig, &siglen))
        || !TEST_size_t_eq(siglen, (size_t)EVP_PKEY_get_size(pkey))
        || !TEST_true(verify(pkey, msg, sizeof(msg), sig, siglen))
        || !TEST_false(verify(pkey, msg, sizeof(msg) - 1, sig, siglen)))
        goto err;

    /*
     * The public key travels as SubjectPublicKeyInfo and still verifies.
     * The smallest curves have so few points that two keys can collide, so
     * another key rejecting the signature is only tested on the others.
     */
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PUBKEY(bio, pkey))
        || !TEST_ptr(pub = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL))
        || !TEST_int_eq(EVP_PKEY_eq(pkey, pub), 1)
        || !TEST_true(verify(pub, msg, sizeof(msg), sig, siglen)))
        goto err;
    if (EVP_PKEY_get_security_bits(pkey) >= 40
        && (!TEST_int_eq(EVP_PKEY_eq(pkey, other), 0)
            || !TEST_false(verify(other, msg, sizeof(msg), sig, siglen))))
        goto err;

    /* The private key travels as PKCS#8 and signs the same way */
    BIO_free(bio);
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem()))
        || !TEST_true(PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL,
            NULL))
        || !TEST_ptr(priv = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL))
        || !TEST_true(sign(priv, msg, sizeof(msg), sig2, &sig2len))
        || !TEST_mem_eq(sig, siglen, sig2, sig2len))
        goto err;

    /* The upper half of a signature is a scalar that must be canonical */
    memset(sig + siglen / 2, 0xff, siglen / 2);
    if (!TEST_false(verify(pkey, msg, sizeof(msg), sig, siglen)))
        goto err;
    ret = 1;
err:
    BIO_free(bio);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(other);
    return ret;
}

/* An octet string that is not a point on the curve is not a public key */
static int test_bad_public_key(int idx)
{
    const char *alg = algs[idx];
    uint8_t pub[EDINMU_MAX_KEYLEN];
    EDINMU_KEY *key = NULL;
    size_t len, i;
    int rejected = 0, ret = 0;

    if (!TEST_ptr(key = ossl_edinmu_key_new(NULL, NULL, alg)))
        return 0;
    len = ossl_edinmu_key_get_len(key);
    /* y = p - 1 + 2^k is never below p */
    memset(pub, 0xff, len);
    pub[len - 1] = 0x7f;
    if (!TEST_false(ossl_edinmu_set_pub(key, pub, len))
        || !TEST_false(ossl_edinmu_set_pub(key, pub, len - 1)))
        goto err;
    /* About half of all y have no x */
    for (i = 2; i < 34; i++) {
        memset(pub, 0, len);
        pub[0] = (uint8_t)i;
        ERR_set_mark();
        if (!ossl_edinmu_set_pub(key, pub, len))
            rejected++;
        ERR_pop_to_mark();
    }
    if (!TEST_int_gt(rejected, 4) || !TEST_int_lt(rejected, 28))
        goto err;
    ret = 1;
err:
    ossl_edinmu_key_free(key);
    return ret;
}

int setup_tests(void)
{
#ifndef OPENSSL_NO_ECX
    ADD_ALL_TESTS(test_matches_ed448, 20);
#endif
    ADD_ALL_TESTS(test_sign_verify, OSSL_NELEM(algs));
    ADD_ALL_TESTS(test_bad_public_key, OSSL_NELEM(algs));
    return 1;
}
