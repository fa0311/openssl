/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/packet.h"
#include "prov/der_edinmu.h"
#include "internal/edinmu_algs.h"

#define MATCH_OID(fn, name, oid)                   \
    if (ossl_edinmu_key_type_matches(key, name)) { \
        alg = ossl_der_oid_id_##fn;                \
        len = sizeof(ossl_der_oid_id_##fn);        \
    }

int ossl_DER_w_algorithmIdentifier_EDINMU(WPACKET *pkt, int tag,
    const EDINMU_KEY *key)
{
    const uint8_t *alg = NULL;
    size_t len = 0;

    EDINMU_ALGS(MATCH_OID)
    if (alg == NULL)
        return 0;
    return ossl_DER_w_begin_sequence(pkt, tag)
        /* No parameters, as for the EdDSA algorithms of RFC 8410 */
        && ossl_DER_w_precompiled(pkt, -1, alg, len)
        && ossl_DER_w_end_sequence(pkt, tag);
}
