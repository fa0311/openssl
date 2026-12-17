/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "crypto/edinmu.h"
#include "internal/packet.h"
#include "internal/sizes.h"
#include "prov/der_edinmu.h"
#include "prov/implementations.h"
#include "prov/providercommon.h"
#include "prov/provider_ctx.h"

static OSSL_FUNC_signature_sign_message_init_fn edinmu_signverify_msg_init;
static OSSL_FUNC_signature_verify_message_init_fn edinmu_signverify_msg_init;
static OSSL_FUNC_signature_sign_fn edinmu_sign;
static OSSL_FUNC_signature_verify_fn edinmu_verify;
static OSSL_FUNC_signature_digest_sign_init_fn edinmu_digest_signverify_init;
static OSSL_FUNC_signature_digest_sign_fn edinmu_digest_sign;
static OSSL_FUNC_signature_digest_verify_fn edinmu_digest_verify;
static OSSL_FUNC_signature_freectx_fn edinmu_freectx;
static OSSL_FUNC_signature_dupctx_fn edinmu_dupctx;
static OSSL_FUNC_signature_get_ctx_params_fn edinmu_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn edinmu_gettable_ctx_params;
static OSSL_FUNC_signature_set_ctx_params_fn edinmu_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn edinmu_settable_ctx_params;

typedef struct {
    EDINMU_KEY *key; /* Not owned: the EVP_PKEY keeps it alive */
    const char *alg;
    uint8_t context_string[EDINMU_MAX_CONTEXT_STRING_LEN];
    size_t context_string_len;
    /* The DER of the AlgorithmIdentifier of the signature algorithm */
    uint8_t aid_buf[OSSL_MAX_ALGORITHM_ID_SIZE];
    size_t aid_len;
} PROV_EDINMU_CTX;

static const OSSL_PARAM edinmu_settable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM edinmu_gettable[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_END
};

static void *edinmu_newctx(void *provctx, const char *alg)
{
    PROV_EDINMU_CTX *ctx;

    if (!ossl_prov_is_running())
        return NULL;
    if ((ctx = OPENSSL_zalloc(sizeof(*ctx))) == NULL)
        return NULL;
    ctx->alg = alg;
    return ctx;
}

static void edinmu_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static void *edinmu_dupctx(void *vctx)
{
    if (!ossl_prov_is_running())
        return NULL;
    return OPENSSL_memdup(vctx, sizeof(PROV_EDINMU_CTX));
}

static void edinmu_set_alg_id_buffer(PROV_EDINMU_CTX *ctx)
{
    WPACKET pkt;
    uint8_t *aid = NULL;

    /*
     * We do not care about DER writing errors.
     * All it really means is that for some reason, there's no
     * AlgorithmIdentifier to be had, but the operation itself is
     * still valid, just as long as it's not used to construct
     * anything that needs an AlgorithmIdentifier.
     */
    ctx->aid_len = 0;
    if (WPACKET_init_der(&pkt, ctx->aid_buf, sizeof(ctx->aid_buf))
        && ossl_DER_w_algorithmIdentifier_EDINMU(&pkt, -1, ctx->key)
        && WPACKET_finish(&pkt)) {
        WPACKET_get_total_written(&pkt, &ctx->aid_len);
        aid = WPACKET_get_curr(&pkt);
    }
    WPACKET_cleanup(&pkt);
    if (aid != NULL && ctx->aid_len != 0)
        memmove(ctx->aid_buf, aid, ctx->aid_len);
}

static int edinmu_signverify_msg_init(void *vctx, void *vkey,
    const OSSL_PARAM params[])
{
    PROV_EDINMU_CTX *ctx = vctx;

    if (!ossl_prov_is_running() || ctx == NULL)
        return 0;
    if (vkey == NULL && ctx->key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_NO_KEY_SET);
        return 0;
    }
    if (vkey != NULL) {
        if (!ossl_edinmu_key_type_matches(vkey, ctx->alg)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
            return 0;
        }
        ctx->key = vkey;
    }
    edinmu_set_alg_id_buffer(ctx);
    return edinmu_set_ctx_params(ctx, params);
}

static int edinmu_digest_signverify_init(void *vctx, const char *mdname,
    void *vkey, const OSSL_PARAM params[])
{
    if (mdname != NULL && mdname[0] != '\0') {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
            "Explicit digest not allowed with EdDSA operations");
        return 0;
    }
    return edinmu_signverify_msg_init(vctx, vkey, params);
}

static int edinmu_sign(void *vctx, unsigned char *sig, size_t *siglen,
    size_t sigsize, const unsigned char *msg, size_t msglen)
{
    PROV_EDINMU_CTX *ctx = vctx;

    if (!ossl_prov_is_running())
        return 0;
    return ossl_edinmu_sign(ctx->key, msg, msglen,
        ctx->context_string, ctx->context_string_len, sig, siglen, sigsize);
}

static int edinmu_verify(void *vctx, const unsigned char *sig, size_t siglen,
    const unsigned char *msg, size_t msglen)
{
    PROV_EDINMU_CTX *ctx = vctx;

    if (!ossl_prov_is_running())
        return 0;
    return ossl_edinmu_verify(ctx->key, msg, msglen,
        ctx->context_string, ctx->context_string_len, sig, siglen);
}

static int edinmu_digest_sign(void *vctx, unsigned char *sig, size_t *siglen,
    size_t sigsize, const unsigned char *tbs, size_t tbslen)
{
    return edinmu_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
}

static int edinmu_digest_verify(void *vctx, const unsigned char *sig,
    size_t siglen, const unsigned char *tbs, size_t tbslen)
{
    return edinmu_verify(vctx, sig, siglen, tbs, tbslen);
}

static int edinmu_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    PROV_EDINMU_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
    if (p != NULL) {
        void *vp = ctx->context_string;

        if (!OSSL_PARAM_get_octet_string(p, &vp, sizeof(ctx->context_string),
                &ctx->context_string_len)) {
            ctx->context_string_len = 0;
            return 0;
        }
    }
    return 1;
}

static const OSSL_PARAM *edinmu_settable_ctx_params(ossl_unused void *vctx,
    ossl_unused void *provctx)
{
    return edinmu_settable;
}

static int edinmu_get_ctx_params(void *vctx, OSSL_PARAM *params)
{
    PROV_EDINMU_CTX *ctx = vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p != NULL
        && !OSSL_PARAM_set_octet_string(p,
            ctx->aid_len == 0 ? NULL : ctx->aid_buf, ctx->aid_len))
        return 0;
    return 1;
}

static const OSSL_PARAM *edinmu_gettable_ctx_params(ossl_unused void *vctx,
    ossl_unused void *provctx)
{
    return edinmu_gettable;
}

#define MAKE_SIGNATURE_FUNCTIONS(fn, alg, oid)                                         \
    static OSSL_FUNC_signature_newctx_fn fn##_newctx;                                  \
    static void *fn##_newctx(void *provctx, const char *propq)                         \
    {                                                                                  \
        return edinmu_newctx(provctx, alg);                                            \
    }                                                                                  \
    const OSSL_DISPATCH ossl_##fn##_signature_functions[] = {                          \
        { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))fn##_newctx },                   \
        { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT,                                       \
            (void (*)(void))edinmu_signverify_msg_init },                              \
        { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))edinmu_sign },                     \
        { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT,                                     \
            (void (*)(void))edinmu_signverify_msg_init },                              \
        { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))edinmu_verify },                 \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,                                        \
            (void (*)(void))edinmu_digest_signverify_init },                           \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))edinmu_digest_sign },       \
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,                                      \
            (void (*)(void))edinmu_digest_signverify_init },                           \
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))edinmu_digest_verify },   \
        { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))edinmu_freectx },               \
        { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))edinmu_dupctx },                 \
        { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))edinmu_set_ctx_params }, \
        { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,                                     \
            (void (*)(void))edinmu_settable_ctx_params },                              \
        { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))edinmu_get_ctx_params }, \
        { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,                                     \
            (void (*)(void))edinmu_gettable_ctx_params },                              \
        OSSL_DISPATCH_END                                                              \
    };

EDINMU_ALGS(MAKE_SIGNATURE_FUNCTIONS)
