/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Generic EdDSA over an Edwards curve x^2 + y^2 = 1 + d x^2 y^2 with a
 * non-square d, following RFC 8032 the way Ed448 instantiates it:
 *
 *   H(x)        = SHAKE256(x, 2 * keylen)
 *   dom(f, c)   = dom_string || octet(f) || octet(OLEN(c)) || c
 *
 * Everything is BIGNUM based and NOT constant time.
 */

#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include <openssl/rand.h>
#include "internal/encoder.h"
#include "crypto/edinmu.h"
#include "edinmu_local.h"

struct edinmu_key_st {
    const EDINMU_PARAMS *params;
    OSSL_LIB_CTX *libctx;
    char *propq;
    uint8_t pub[EDINMU_MAX_KEYLEN];
    uint8_t *priv; /* secure memory, params->keylen octets */
    int has_pub;
};

typedef struct {
    BIGNUM *X, *Y, *Z;
} EDINMU_POINT;

typedef struct {
    const EDINMU_PARAMS *params;
    BN_CTX *bnctx;
    BIGNUM *p, *d, *order;
    EDINMU_POINT base;
} EDINMU_GROUP;

/* ---------------------------------------------------------------------- */
/* Group arithmetic */

static int point_new(EDINMU_GROUP *g, EDINMU_POINT *pt)
{
    pt->X = BN_CTX_get(g->bnctx);
    pt->Y = BN_CTX_get(g->bnctx);
    pt->Z = BN_CTX_get(g->bnctx);
    return pt->Z != NULL;
}

static int point_copy(EDINMU_POINT *r, const EDINMU_POINT *a)
{
    return BN_copy(r->X, a->X) != NULL
        && BN_copy(r->Y, a->Y) != NULL
        && BN_copy(r->Z, a->Z) != NULL;
}

static int point_set_identity(EDINMU_POINT *r)
{
    BN_zero(r->X);
    return BN_one(r->Y) && BN_one(r->Z);
}

static void group_free(EDINMU_GROUP *g)
{
    if (g->bnctx != NULL) {
        BN_CTX_end(g->bnctx);
        BN_CTX_free(g->bnctx);
    }
    g->bnctx = NULL;
}

static int group_init(EDINMU_GROUP *g, const EDINMU_PARAMS *params,
    OSSL_LIB_CTX *libctx)
{
    memset(g, 0, sizeof(*g));
    g->params = params;
    if ((g->bnctx = BN_CTX_secure_new_ex(libctx)) == NULL)
        return 0;
    BN_CTX_start(g->bnctx);
    g->p = BN_CTX_get(g->bnctx);
    g->d = BN_CTX_get(g->bnctx);
    g->order = BN_CTX_get(g->bnctx);
    if (g->order == NULL || !point_new(g, &g->base))
        goto err;
    if (!BN_dec2bn(&g->p, params->p)
        || !BN_dec2bn(&g->d, params->d)
        || !BN_nnmod(g->d, g->d, g->p, g->bnctx)
        || !BN_dec2bn(&g->order, params->order)
        || !BN_dec2bn(&g->base.X, params->base_x)
        || !BN_dec2bn(&g->base.Y, params->base_y)
        || !BN_one(g->base.Z))
        goto err;
    return 1;
err:
    group_free(g);
    return 0;
}

/*
 * Unified, complete addition in projective coordinates (add-2007-bl with
 * a = 1). r may alias a and/or b, and a may equal b.
 */
static int point_add(EDINMU_GROUP *g, EDINMU_POINT *r,
    const EDINMU_POINT *a, const EDINMU_POINT *b)
{
    BN_CTX *ctx = g->bnctx;
    const BIGNUM *p = g->p;
    BIGNUM *A, *B, *C, *D, *E, *F, *G, *T, *U;
    int ret = 0;

    BN_CTX_start(ctx);
    A = BN_CTX_get(ctx);
    B = BN_CTX_get(ctx);
    C = BN_CTX_get(ctx);
    D = BN_CTX_get(ctx);
    E = BN_CTX_get(ctx);
    F = BN_CTX_get(ctx);
    G = BN_CTX_get(ctx);
    T = BN_CTX_get(ctx);
    U = BN_CTX_get(ctx);
    if (U == NULL)
        goto err;

    if (!BN_mod_mul(A, a->Z, b->Z, p, ctx) /* A = Z1 Z2 */
        || !BN_mod_sqr(B, A, p, ctx) /* B = A^2 */
        || !BN_mod_mul(C, a->X, b->X, p, ctx) /* C = X1 X2 */
        || !BN_mod_mul(D, a->Y, b->Y, p, ctx) /* D = Y1 Y2 */
        || !BN_mod_mul(E, C, D, p, ctx)
        || !BN_mod_mul(E, E, g->d, p, ctx) /* E = d C D */
        || !BN_mod_sub(F, B, E, p, ctx) /* F = B - E */
        || !BN_mod_add(G, B, E, p, ctx) /* G = B + E */
        || !BN_mod_add(T, a->X, a->Y, p, ctx)
        || !BN_mod_add(U, b->X, b->Y, p, ctx)
        || !BN_mod_mul(T, T, U, p, ctx)
        || !BN_mod_sub(T, T, C, p, ctx)
        || !BN_mod_sub(T, T, D, p, ctx) /* T = (X1+Y1)(X2+Y2) - C - D */
        || !BN_mod_sub(U, D, C, p, ctx) /* U = D - C */
        || !BN_mod_mul(T, T, F, p, ctx)
        || !BN_mod_mul(r->X, T, A, p, ctx) /* X3 = A F T */
        || !BN_mod_mul(U, U, G, p, ctx)
        || !BN_mod_mul(r->Y, U, A, p, ctx) /* Y3 = A G U */
        || !BN_mod_mul(r->Z, F, G, p, ctx)) /* Z3 = F G */
        goto err;
    ret = 1;
err:
    BN_CTX_end(ctx);
    return ret;
}

/* r = [k]pt with a ladder of fixed length. r must not alias pt. */
static int point_mul(EDINMU_GROUP *g, EDINMU_POINT *r, const BIGNUM *k,
    const EDINMU_POINT *pt)
{
    BN_CTX *ctx = g->bnctx;
    EDINMU_POINT r1;
    int i, ret = 0;

    if (BN_is_negative(k) || BN_num_bits(k) > g->params->top_bit + 1)
        return 0;

    BN_CTX_start(ctx);
    if (!point_new(g, &r1)
        || !point_set_identity(r)
        || !point_copy(&r1, pt))
        goto err;

    for (i = g->params->top_bit; i >= 0; i--) {
        if (BN_is_bit_set(k, i)) {
            if (!point_add(g, r, r, &r1) || !point_add(g, &r1, &r1, &r1))
                goto err;
        } else {
            if (!point_add(g, &r1, r, &r1) || !point_add(g, r, r, r))
                goto err;
        }
    }
    ret = 1;
err:
    BN_CTX_end(ctx);
    return ret;
}

static int point_encode(EDINMU_GROUP *g, uint8_t *out, const EDINMU_POINT *pt)
{
    BN_CTX *ctx = g->bnctx;
    size_t len = g->params->keylen;
    BIGNUM *zinv, *x, *y;
    int ret = 0;

    BN_CTX_start(ctx);
    zinv = BN_CTX_get(ctx);
    x = BN_CTX_get(ctx);
    y = BN_CTX_get(ctx);
    if (y == NULL
        || BN_mod_inverse(zinv, pt->Z, g->p, ctx) == NULL
        || !BN_mod_mul(x, pt->X, zinv, g->p, ctx)
        || !BN_mod_mul(y, pt->Y, zinv, g->p, ctx)
        || BN_bn2lebinpad(y, out, (int)len) != (int)len)
        goto err;
    if (BN_is_odd(x))
        out[len - 1] |= 0x80;
    ret = 1;
err:
    BN_CTX_end(ctx);
    return ret;
}

static int point_decode(EDINMU_GROUP *g, EDINMU_POINT *pt, const uint8_t *in)
{
    BN_CTX *ctx = g->bnctx;
    size_t len = g->params->keylen;
    uint8_t buf[EDINMU_MAX_KEYLEN];
    BIGNUM *u, *v;
    int sign, ret = 0;

    memcpy(buf, in, len);
    sign = buf[len - 1] >> 7;
    buf[len - 1] &= 0x7f;

    BN_CTX_start(ctx);
    u = BN_CTX_get(ctx);
    v = BN_CTX_get(ctx);
    if (v == NULL
        || BN_lebin2bn(buf, (int)len, pt->Y) == NULL
        || BN_cmp(pt->Y, g->p) >= 0)
        goto err;

    /* x^2 = (1 - y^2) / (1 - d y^2); the denominator is never zero */
    if (!BN_mod_sqr(u, pt->Y, g->p, ctx)
        || !BN_mod_mul(v, u, g->d, g->p, ctx)
        || !BN_sub(v, BN_value_one(), v)
        || !BN_nnmod(v, v, g->p, ctx)
        || !BN_sub(u, BN_value_one(), u)
        || !BN_nnmod(u, u, g->p, ctx)
        || BN_mod_inverse(v, v, g->p, ctx) == NULL
        || !BN_mod_mul(u, u, v, g->p, ctx))
        goto err;

    ERR_set_mark();
    if (BN_mod_sqrt(pt->X, u, g->p, ctx) == NULL) {
        ERR_pop_to_mark();
        goto err;
    }
    ERR_clear_last_mark();

    if (BN_is_zero(pt->X)) {
        if (sign)
            goto err;
    } else if (BN_is_odd(pt->X) != sign) {
        if (!BN_sub(pt->X, g->p, pt->X))
            goto err;
    }
    if (!BN_one(pt->Z))
        goto err;
    ret = 1;
err:
    BN_CTX_end(ctx);
    return ret;
}

/* ---------------------------------------------------------------------- */
/* Hashing */

static int edinmu_hash(const EDINMU_KEY *key, uint8_t *out, size_t outlen,
    const uint8_t *in1, size_t in1len,
    const uint8_t *in2, size_t in2len,
    const uint8_t *in3, size_t in3len,
    const uint8_t *in4, size_t in4len)
{
    EVP_MD *md = EVP_MD_fetch(key->libctx, "SHAKE256", key->propq);
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    int ret = 0;

    if (md == NULL || mdctx == NULL)
        goto err;
    if (!EVP_DigestInit_ex(mdctx, md, NULL)
        || (in1 != NULL && !EVP_DigestUpdate(mdctx, in1, in1len))
        || (in2 != NULL && !EVP_DigestUpdate(mdctx, in2, in2len))
        || (in3 != NULL && !EVP_DigestUpdate(mdctx, in3, in3len))
        || (in4 != NULL && !EVP_DigestUpdate(mdctx, in4, in4len))
        || !EVP_DigestFinalXOF(mdctx, out, outlen))
        goto err;
    ret = 1;
err:
    EVP_MD_CTX_free(mdctx);
    EVP_MD_free(md);
    return ret;
}

/* dom(0, context); |dom| must have room for the string plus 2 + 255 octets */
static size_t edinmu_dom(const EDINMU_PARAMS *params, uint8_t *dom,
    const uint8_t *context, size_t context_len)
{
    size_t n = strlen(params->dom);

    memcpy(dom, params->dom, n);
    dom[n++] = 0; /* phflag */
    dom[n++] = (uint8_t)context_len;
    if (context_len > 0)
        memcpy(dom + n, context, context_len);
    return n + context_len;
}

/* Expand the private key into the clamped scalar octets and the prefix */
static int edinmu_expand(const EDINMU_KEY *key, uint8_t *h)
{
    const EDINMU_PARAMS *params = key->params;
    size_t len = params->keylen, top = params->top_bit / 8, i;

    if (!edinmu_hash(key, h, 2 * len, key->priv, len, NULL, 0, NULL, 0, NULL, 0))
        return 0;
    h[0] &= (uint8_t)~((1u << params->cofactor_bits) - 1);
    h[top] &= (uint8_t)((1u << (params->top_bit % 8)) - 1);
    h[top] |= (uint8_t)(1u << (params->top_bit % 8));
    for (i = top + 1; i < len; i++)
        h[i] = 0;
    return 1;
}

static int edinmu_public_from_private(const EDINMU_KEY *key, uint8_t *pub)
{
    const EDINMU_PARAMS *params = key->params;
    EDINMU_GROUP g;
    EDINMU_POINT A;
    BIGNUM *s;
    uint8_t h[2 * EDINMU_MAX_KEYLEN];
    int ret = 0;

    if (!group_init(&g, params, key->libctx))
        return 0;
    s = BN_CTX_get(g.bnctx);
    if (s == NULL
        || !point_new(&g, &A)
        || !edinmu_expand(key, h)
        || BN_lebin2bn(h, (int)params->keylen, s) == NULL
        || !point_mul(&g, &A, s, &g.base)
        || !point_encode(&g, pub, &A))
        goto err;
    ret = 1;
err:
    OPENSSL_cleanse(h, sizeof(h));
    group_free(&g);
    return ret;
}

/* ---------------------------------------------------------------------- */
/* Signatures */

int ossl_edinmu_sign(const EDINMU_KEY *key,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *context, size_t context_len,
    uint8_t *sig, size_t *sig_len, size_t sig_size)
{
    const EDINMU_PARAMS *params;
    EDINMU_GROUP g;
    EDINMU_POINT R;
    BIGNUM *s, *r, *k;
    uint8_t h[2 * EDINMU_MAX_KEYLEN], digest[2 * EDINMU_MAX_KEYLEN];
    uint8_t dom[64 + 2 + EDINMU_MAX_CONTEXT_STRING_LEN];
    size_t len, dom_len;
    int ret = 0;

    if (key == NULL || key->priv == NULL || !key->has_pub) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    params = key->params;
    len = params->keylen;
    if (sig == NULL) {
        *sig_len = 2 * len;
        return 1;
    }
    if (sig_size < 2 * len) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
        return 0;
    }
    if (context_len > EDINMU_MAX_CONTEXT_STRING_LEN) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DATA);
        return 0;
    }

    if (!group_init(&g, params, key->libctx))
        return 0;
    s = BN_CTX_get(g.bnctx);
    r = BN_CTX_get(g.bnctx);
    k = BN_CTX_get(g.bnctx);
    if (k == NULL || !point_new(&g, &R))
        goto err;

    dom_len = edinmu_dom(params, dom, context, context_len);

    /* r = H(dom || prefix || M) mod L, R = [r]B */
    if (!edinmu_expand(key, h)
        || BN_lebin2bn(h, (int)len, s) == NULL
        || !edinmu_hash(key, digest, 2 * len, dom, dom_len, h + len, len,
            msg, msg_len, NULL, 0)
        || BN_lebin2bn(digest, (int)(2 * len), r) == NULL
        || !BN_nnmod(r, r, g.order, g.bnctx)
        || !point_mul(&g, &R, r, &g.base)
        || !point_encode(&g, sig, &R))
        goto err;

    /* k = H(dom || R || A || M) mod L, S = (r + k s) mod L */
    if (!edinmu_hash(key, digest, 2 * len, dom, dom_len, sig, len,
            key->pub, len, msg, msg_len)
        || BN_lebin2bn(digest, (int)(2 * len), k) == NULL
        || !BN_nnmod(k, k, g.order, g.bnctx)
        || !BN_mod_mul(k, k, s, g.order, g.bnctx)
        || !BN_mod_add(k, k, r, g.order, g.bnctx)
        || BN_bn2lebinpad(k, sig + len, (int)len) != (int)len)
        goto err;

    *sig_len = 2 * len;
    ret = 1;
err:
    OPENSSL_cleanse(h, sizeof(h));
    OPENSSL_cleanse(digest, sizeof(digest));
    group_free(&g);
    return ret;
}

int ossl_edinmu_verify(const EDINMU_KEY *key,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *context, size_t context_len,
    const uint8_t *sig, size_t sig_len)
{
    const EDINMU_PARAMS *params;
    EDINMU_GROUP g;
    EDINMU_POINT A, R, T;
    BIGNUM *S, *k;
    uint8_t digest[2 * EDINMU_MAX_KEYLEN], check[EDINMU_MAX_KEYLEN];
    uint8_t dom[64 + 2 + EDINMU_MAX_CONTEXT_STRING_LEN];
    size_t len, dom_len;
    int ret = 0;

    if (key == NULL || !key->has_pub) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    params = key->params;
    len = params->keylen;
    if (sig_len != 2 * len || context_len > EDINMU_MAX_CONTEXT_STRING_LEN)
        return 0;

    if (!group_init(&g, params, key->libctx))
        return 0;
    S = BN_CTX_get(g.bnctx);
    k = BN_CTX_get(g.bnctx);
    if (k == NULL
        || !point_new(&g, &A)
        || !point_new(&g, &R)
        || !point_new(&g, &T))
        goto err;

    dom_len = edinmu_dom(params, dom, context, context_len);

    /* Accept only a canonical S and a public key that is on the curve */
    if (BN_lebin2bn(sig + len, (int)len, S) == NULL
        || BN_cmp(S, g.order) >= 0
        || !point_decode(&g, &A, key->pub))
        goto err;

    /* k = H(dom || R || A || M) mod L */
    if (!edinmu_hash(key, digest, 2 * len, dom, dom_len, sig, len,
            key->pub, len, msg, msg_len)
        || BN_lebin2bn(digest, (int)(2 * len), k) == NULL
        || !BN_nnmod(k, k, g.order, g.bnctx))
        goto err;

    /* R' = [S]B - [k]A must encode to the R in the signature */
    if (!point_mul(&g, &T, k, &A)
        || !BN_sub(T.X, g.p, T.X)
        || !BN_nnmod(T.X, T.X, g.p, g.bnctx)
        || !point_mul(&g, &R, S, &g.base)
        || !point_add(&g, &R, &R, &T)
        || !point_encode(&g, check, &R))
        goto err;

    ret = CRYPTO_memcmp(check, sig, len) == 0;
err:
    group_free(&g);
    return ret;
}

/* ---------------------------------------------------------------------- */
/* Keys */

EDINMU_KEY *ossl_edinmu_key_new(OSSL_LIB_CTX *libctx, const char *propq,
    const char *alg)
{
    const EDINMU_PARAMS *params = ossl_edinmu_params_get(alg);
    EDINMU_KEY *key;

    if (params == NULL)
        return NULL;
    if ((key = OPENSSL_zalloc(sizeof(*key))) == NULL)
        return NULL;
    key->params = params;
    key->libctx = libctx;
    if (propq != NULL && (key->propq = OPENSSL_strdup(propq)) == NULL) {
        OPENSSL_free(key);
        return NULL;
    }
    return key;
}

void ossl_edinmu_key_free(EDINMU_KEY *key)
{
    if (key == NULL)
        return;
    OPENSSL_secure_clear_free(key->priv, key->params->keylen);
    OPENSSL_free(key->propq);
    OPENSSL_free(key);
}

EDINMU_KEY *ossl_edinmu_key_dup(const EDINMU_KEY *src, int selection)
{
    EDINMU_KEY *ret;

    if (src == NULL)
        return NULL;
    if ((ret = OPENSSL_zalloc(sizeof(*ret))) == NULL)
        return NULL;
    ret->params = src->params;
    ret->libctx = src->libctx;
    if (src->propq != NULL && (ret->propq = OPENSSL_strdup(src->propq)) == NULL)
        goto err;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0 && src->has_pub) {
        memcpy(ret->pub, src->pub, src->params->keylen);
        ret->has_pub = 1;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && src->priv != NULL) {
        ret->priv = OPENSSL_secure_malloc(src->params->keylen);
        if (ret->priv == NULL)
            goto err;
        memcpy(ret->priv, src->priv, src->params->keylen);
    }
    return ret;
err:
    ossl_edinmu_key_free(ret);
    return NULL;
}

int ossl_edinmu_key_equal(const EDINMU_KEY *key1, const EDINMU_KEY *key2,
    int selection)
{
    size_t len;
    int checked = 0;

    if (key1->params != key2->params)
        return 0;
    len = key1->params->keylen;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
        && key1->has_pub && key2->has_pub) {
        if (memcmp(key1->pub, key2->pub, len) != 0)
            return 0;
        checked = 1;
    }
    if (!checked && (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && key1->priv != NULL && key2->priv != NULL) {
        if (CRYPTO_memcmp(key1->priv, key2->priv, len) != 0)
            return 0;
        checked = 1;
    }
    return checked || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0;
}

int ossl_edinmu_key_has(const EDINMU_KEY *key, int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && !key->has_pub)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->priv == NULL)
        return 0;
    return 1;
}

int ossl_edinmu_key_pairwise_check(const EDINMU_KEY *key)
{
    uint8_t pub[EDINMU_MAX_KEYLEN];

    if (key->priv == NULL || !key->has_pub)
        return 0;
    if (!edinmu_public_from_private(key, pub))
        return 0;
    return memcmp(pub, key->pub, key->params->keylen) == 0;
}

int ossl_edinmu_set_pub(EDINMU_KEY *key, const uint8_t *pub, size_t len)
{
    EDINMU_GROUP g;
    EDINMU_POINT A;
    int ok;

    if (len != key->params->keylen) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return 0;
    }
    /* Refuse anything that is not the encoding of a point on the curve */
    if (!group_init(&g, key->params, key->libctx))
        return 0;
    ok = point_new(&g, &A) && point_decode(&g, &A, pub);
    group_free(&g);
    if (!ok) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        return 0;
    }
    memcpy(key->pub, pub, len);
    key->has_pub = 1;
    return 1;
}

int ossl_edinmu_set_priv(EDINMU_KEY *key, const uint8_t *priv, size_t len)
{
    if (len != key->params->keylen) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return 0;
    }
    if (key->priv == NULL
        && (key->priv = OPENSSL_secure_malloc(len)) == NULL)
        return 0;
    memcpy(key->priv, priv, len);
    if (!edinmu_public_from_private(key, key->pub)) {
        OPENSSL_secure_clear_free(key->priv, len);
        key->priv = NULL;
        key->has_pub = 0;
        return 0;
    }
    key->has_pub = 1;
    return 1;
}

int ossl_edinmu_key_fromdata(EDINMU_KEY *key, const OSSL_PARAM *pub,
    const OSSL_PARAM *priv, int include_priv)
{
    const void *data = NULL;
    size_t len = 0;

    if (include_priv && priv != NULL) {
        uint8_t derived[EDINMU_MAX_KEYLEN];

        if (!OSSL_PARAM_get_octet_string_ptr(priv, &data, &len)
            || !ossl_edinmu_set_priv(key, data, len))
            return 0;
        if (pub == NULL)
            return 1;
        /* A public key that comes with the private key must match it */
        memcpy(derived, key->pub, key->params->keylen);
        if (!OSSL_PARAM_get_octet_string_ptr(pub, &data, &len)
            || len != key->params->keylen
            || memcmp(derived, data, len) != 0) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
            return 0;
        }
        return 1;
    }
    if (pub == NULL)
        return 0;
    return OSSL_PARAM_get_octet_string_ptr(pub, &data, &len)
        && ossl_edinmu_set_pub(key, data, len);
}

int ossl_edinmu_generate_key(EDINMU_KEY *key)
{
    uint8_t seed[EDINMU_MAX_KEYLEN];
    size_t len = key->params->keylen;
    int ret;

    if (RAND_priv_bytes_ex(key->libctx, seed, len, 0) <= 0)
        return 0;
    ret = ossl_edinmu_set_priv(key, seed, len);
    OPENSSL_cleanse(seed, sizeof(seed));
    return ret;
}

OSSL_LIB_CTX *ossl_edinmu_key_get0_libctx(const EDINMU_KEY *key)
{
    return key->libctx;
}

const uint8_t *ossl_edinmu_key_get_pub(const EDINMU_KEY *key)
{
    return key->has_pub ? key->pub : NULL;
}

const uint8_t *ossl_edinmu_key_get_priv(const EDINMU_KEY *key)
{
    return key->priv;
}

size_t ossl_edinmu_key_get_len(const EDINMU_KEY *key)
{
    return key->params->keylen;
}

size_t ossl_edinmu_key_get_sig_len(const EDINMU_KEY *key)
{
    return 2 * key->params->keylen;
}

int ossl_edinmu_key_get_bits(const EDINMU_KEY *key)
{
    return key->params->bits;
}

int ossl_edinmu_key_get_security_bits(const EDINMU_KEY *key)
{
    return key->params->secbits;
}

const char *ossl_edinmu_key_get_name(const EDINMU_KEY *key)
{
    return key->params->alg;
}

int ossl_edinmu_key_type_matches(const EDINMU_KEY *key, const char *alg)
{
    return OPENSSL_strcasecmp(key->params->alg, alg) == 0;
}

int ossl_edinmu_key_to_text(BIO *out, const EDINMU_KEY *key, int selection)
{
    const char *name;
    size_t len;

    if (out == NULL || key == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    name = key->params->alg;
    len = key->params->keylen;
    if (!key->has_pub) {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_MISSING_KEY,
            "no %s key material available", name);
        return 0;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        if (key->priv == NULL) {
            ERR_raise_data(ERR_LIB_PROV, PROV_R_MISSING_KEY,
                "no %s key material available", name);
            return 0;
        }
        if (BIO_printf(out, "%s Private-Key:\n", name) <= 0
            || !ossl_bio_print_labeled_buf(out, "priv:", key->priv, len))
            return 0;
    } else if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (BIO_printf(out, "%s Public-Key:\n", name) <= 0)
            return 0;
    }
    return ossl_bio_print_labeled_buf(out, "pub:", key->pub, len);
}
