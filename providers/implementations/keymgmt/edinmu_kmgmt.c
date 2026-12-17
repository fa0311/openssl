/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "crypto/edinmu.h"
#include "internal/param_build_set.h"
#include "prov/implementations.h"
#include "prov/providercommon.h"
#include "prov/provider_ctx.h"

static OSSL_FUNC_keymgmt_free_fn edinmu_free_key;
static OSSL_FUNC_keymgmt_has_fn edinmu_has;
static OSSL_FUNC_keymgmt_match_fn edinmu_match;
static OSSL_FUNC_keymgmt_import_fn edinmu_import;
static OSSL_FUNC_keymgmt_export_fn edinmu_export;
static OSSL_FUNC_keymgmt_import_types_fn edinmu_imexport_types;
static OSSL_FUNC_keymgmt_export_types_fn edinmu_imexport_types;
static OSSL_FUNC_keymgmt_load_fn edinmu_load;
static OSSL_FUNC_keymgmt_get_params_fn edinmu_get_params;
static OSSL_FUNC_keymgmt_gettable_params_fn edinmu_gettable_params;
static OSSL_FUNC_keymgmt_validate_fn edinmu_validate;
static OSSL_FUNC_keymgmt_gen_init_fn edinmu_gen_init;
static OSSL_FUNC_keymgmt_gen_cleanup_fn edinmu_gen_cleanup;
static OSSL_FUNC_keymgmt_gen_set_params_fn edinmu_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn edinmu_gen_settable_params;
static OSSL_FUNC_keymgmt_dup_fn edinmu_dup_key;

struct edinmu_gen_ctx {
    OSSL_LIB_CTX *libctx;
    char *propq;
};

static const OSSL_PARAM edinmu_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM edinmu_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM edinmu_gen_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_END
};

static void *edinmu_new_key(void *provctx, const char *alg)
{
    if (!ossl_prov_is_running())
        return NULL;
    return ossl_edinmu_key_new(PROV_LIBCTX_OF(provctx), NULL, alg);
}

static void edinmu_free_key(void *keydata)
{
    ossl_edinmu_key_free(keydata);
}

static void *edinmu_dup_key(const void *keydata_from, int selection)
{
    if (!ossl_prov_is_running())
        return NULL;
    return ossl_edinmu_key_dup(keydata_from, selection);
}

static int edinmu_has(const void *keydata, int selection)
{
    if (!ossl_prov_is_running() || keydata == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1; /* the selection is not missing */
    return ossl_edinmu_key_has(keydata, selection);
}

static int edinmu_match(const void *keydata1, const void *keydata2,
    int selection)
{
    if (!ossl_prov_is_running() || keydata1 == NULL || keydata2 == NULL)
        return 0;
    return ossl_edinmu_key_equal(keydata1, keydata2, selection);
}

static int edinmu_validate(const void *keydata, int selection, int checktype)
{
    if (!edinmu_has(keydata, selection))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == OSSL_KEYMGMT_SELECT_KEYPAIR)
        return ossl_edinmu_key_pairwise_check(keydata);
    return 1;
}

static int edinmu_import(void *keydata, int selection,
    const OSSL_PARAM params[])
{
    if (!ossl_prov_is_running() || keydata == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    return ossl_edinmu_key_fromdata(keydata,
        OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY),
        OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY),
        (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0);
}

static const OSSL_PARAM *edinmu_imexport_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return NULL;
    return edinmu_key_types;
}

static int edinmu_export(void *keydata, int selection, OSSL_CALLBACK *param_cb,
    void *cbarg)
{
    EDINMU_KEY *key = keydata;
    OSSL_PARAM_BLD *tmpl;
    OSSL_PARAM *params = NULL;
    size_t len;
    int ret = 0;

    if (!ossl_prov_is_running() || key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    /* Whatever the selection is, there is nothing to export without this */
    if (ossl_edinmu_key_get_pub(key) == NULL)
        return 0;

    if ((tmpl = OSSL_PARAM_BLD_new()) == NULL)
        return 0;
    len = ossl_edinmu_key_get_len(key);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && ossl_edinmu_key_get_priv(key) != NULL
        && !ossl_param_build_set_octet_string(tmpl, NULL,
            OSSL_PKEY_PARAM_PRIV_KEY, ossl_edinmu_key_get_priv(key), len))
        goto err;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
        && !ossl_param_build_set_octet_string(tmpl, NULL,
            OSSL_PKEY_PARAM_PUB_KEY, ossl_edinmu_key_get_pub(key), len))
        goto err;

    if ((params = OSSL_PARAM_BLD_to_param(tmpl)) == NULL)
        goto err;
    ret = param_cb(params, cbarg);
    OSSL_PARAM_clear_free(params);
err:
    OSSL_PARAM_BLD_free(tmpl);
    return ret;
}

static const OSSL_PARAM *edinmu_gettable_params(void *provctx)
{
    return edinmu_gettable;
}

static int edinmu_get_params(void *keydata, OSSL_PARAM params[])
{
    EDINMU_KEY *key = keydata;
    OSSL_PARAM *p;
    size_t len;

    if (key == NULL)
        return 0;
    len = ossl_edinmu_key_get_len(key);

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, ossl_edinmu_key_get_bits(key)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, ossl_edinmu_key_get_security_bits(key)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL
        && !OSSL_PARAM_set_int(p, (int)ossl_edinmu_key_get_sig_len(key)))
        return 0;
    /* The signature hashes the message itself: no digest can be chosen */
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, ""))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
        && ossl_edinmu_key_get_pub(key) != NULL
        && !OSSL_PARAM_set_octet_string(p, ossl_edinmu_key_get_pub(key), len))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
        && ossl_edinmu_key_get_priv(key) != NULL
        && !OSSL_PARAM_set_octet_string(p, ossl_edinmu_key_get_priv(key), len))
        return 0;
    return 1;
}

static void *edinmu_load(const void *reference, size_t reference_sz)
{
    EDINMU_KEY *key = NULL;

    if (ossl_prov_is_running() && reference_sz == sizeof(key)) {
        /* The contents of the reference is the address to our object */
        key = *(EDINMU_KEY **)reference;
        /* We grabbed, so we detach it */
        *(EDINMU_KEY **)reference = NULL;
        return key;
    }
    return NULL;
}

static void *edinmu_gen_init(void *provctx, int selection,
    const OSSL_PARAM params[])
{
    struct edinmu_gen_ctx *gctx;

    if (!ossl_prov_is_running())
        return NULL;
    if ((gctx = OPENSSL_zalloc(sizeof(*gctx))) == NULL)
        return NULL;
    gctx->libctx = PROV_LIBCTX_OF(provctx);
    if (!edinmu_gen_set_params(gctx, params)) {
        OPENSSL_free(gctx);
        return NULL;
    }
    return gctx;
}

static int edinmu_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    struct edinmu_gen_ctx *gctx = genctx;
    const OSSL_PARAM *p;

    if (gctx == NULL)
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PROPERTIES);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING)
            return 0;
        OPENSSL_free(gctx->propq);
        if ((gctx->propq = OPENSSL_strdup(p->data)) == NULL)
            return 0;
    }
    return 1;
}

static const OSSL_PARAM *edinmu_gen_settable_params(ossl_unused void *genctx,
    ossl_unused void *provctx)
{
    return edinmu_gen_settable;
}

static void *edinmu_gen(void *genctx, const char *alg)
{
    struct edinmu_gen_ctx *gctx = genctx;
    EDINMU_KEY *key;

    if (!ossl_prov_is_running())
        return NULL;
    if ((key = ossl_edinmu_key_new(gctx->libctx, gctx->propq, alg)) == NULL)
        return NULL;
    if (!ossl_edinmu_generate_key(key)) {
        ossl_edinmu_key_free(key);
        return NULL;
    }
    return key;
}

static void edinmu_gen_cleanup(void *genctx)
{
    struct edinmu_gen_ctx *gctx = genctx;

    if (gctx == NULL)
        return;
    OPENSSL_free(gctx->propq);
    OPENSSL_free(gctx);
}

#define MAKE_KEYMGMT_FUNCTIONS(fn, alg, oid)                                           \
    static OSSL_FUNC_keymgmt_new_fn fn##_new_key;                                      \
    static OSSL_FUNC_keymgmt_gen_fn fn##_gen;                                          \
    static void *fn##_new_key(void *provctx)                                           \
    {                                                                                  \
        return edinmu_new_key(provctx, alg);                                           \
    }                                                                                  \
    static void *fn##_gen(void *genctx, OSSL_CALLBACK *osslcb, void *cbarg)            \
    {                                                                                  \
        return edinmu_gen(genctx, alg);                                                \
    }                                                                                  \
    const OSSL_DISPATCH ossl_##fn##_keymgmt_functions[] = {                            \
        { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))fn##_new_key },                       \
        { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))edinmu_free_key },                   \
        { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))edinmu_dup_key },                     \
        { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))edinmu_has },                         \
        { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))edinmu_match },                     \
        { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))edinmu_import },                   \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))edinmu_imexport_types },     \
        { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))edinmu_export },                   \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))edinmu_imexport_types },     \
        { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))edinmu_load },                       \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))edinmu_get_params },           \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))edinmu_gettable_params }, \
        { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))edinmu_validate },               \
        { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))edinmu_gen_init },               \
        { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))fn##_gen },                           \
        { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))edinmu_gen_cleanup },         \
        { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                            \
            (void (*)(void))edinmu_gen_set_params },                                   \
        { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                       \
            (void (*)(void))edinmu_gen_settable_params },                              \
        OSSL_DISPATCH_END                                                              \
    };

EDINMU_ALGS(MAKE_KEYMGMT_FUNCTIONS)
