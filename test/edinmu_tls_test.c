/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include "internal/edinmu_algs.h"
#include "internal/nelem.h"
#include "helpers/ssltestlib.h"
#include "testutil.h"

#define EDINMU_NAMES(idx, tlsname, alg, oid, code_point, sec_bits) \
    { tlsname, alg },
static const struct {
    const char *tlsname;
    const char *alg;
} sigalgs[] = {
    EDINMU_TLS_SIGALGS(EDINMU_NAMES)
};

static X509 *self_signed(EVP_PKEY *pkey)
{
    X509 *cert = X509_new();
    X509_NAME *name = X509_NAME_new();

    if (!TEST_ptr(cert)
        || !TEST_ptr(name)
        || !TEST_true(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (const unsigned char *)"localhost", -1, -1, 0))
        || !TEST_true(X509_set_version(cert, X509_VERSION_3))
        || !TEST_true(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notBefore(cert), -3600))
        || !TEST_ptr(X509_gmtime_adj(X509_getm_notAfter(cert), 3600))
        || !TEST_true(X509_set_pubkey(cert, pkey))
        || !TEST_true(X509_set_subject_name(cert, name))
        || !TEST_true(X509_set_issuer_name(cert, name))
        || !TEST_int_gt(X509_sign(cert, pkey, NULL), 0)) {
        X509_free(cert);
        cert = NULL;
    }
    X509_NAME_free(name);
    return cert;
}

/*
 * A TLS 1.3 handshake in which the server proves that it holds the key of a
 * self-signed certificate. With |offer| the client offers the signature
 * algorithm of that key, and without it the handshake has to fail.
 */
static int handshake(int idx, int offer)
{
    const char *tlsname = sigalgs[idx].tlsname;
    const char *peer_sigalg = NULL;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *sssl = NULL, *cssl = NULL;
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int ret = 0;

    if (!TEST_ptr(pkey = EVP_PKEY_Q_keygen(NULL, NULL, sigalgs[idx].alg))
        || !TEST_ptr(cert = self_signed(pkey))
        || !TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, NULL, NULL)))
        goto err;

    /* Some of the curves are far below what any security level accepts */
    SSL_CTX_set_security_level(sctx, 0);
    SSL_CTX_set_security_level(cctx, 0);

    if (!TEST_true(SSL_CTX_use_certificate(sctx, cert))
        || !TEST_true(SSL_CTX_use_PrivateKey(sctx, pkey))
        || !TEST_true(SSL_CTX_check_private_key(sctx))
        || !TEST_true(X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), cert))
        || !TEST_true(SSL_CTX_set1_sigalgs_list(cctx,
            offer ? tlsname : "rsa_pss_rsae_sha256")))
        goto err;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &sssl, &cssl, NULL, NULL)))
        goto err;
    if (!offer) {
        ret = TEST_false(create_ssl_connection(sssl, cssl, SSL_ERROR_NONE));
        goto err;
    }
    if (!TEST_true(create_ssl_connection(sssl, cssl, SSL_ERROR_NONE))
        || !TEST_long_eq(SSL_get_verify_result(cssl), X509_V_OK)
        || !TEST_true(SSL_get0_peer_signature_name(cssl, &peer_sigalg))
        || !TEST_str_eq(peer_sigalg, tlsname))
        goto err;
    ret = 1;
err:
    SSL_free(sssl);
    SSL_free(cssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ret;
}

static int test_handshake(int idx)
{
    return handshake(idx, 1);
}

static int test_handshake_not_offered(int idx)
{
    return handshake(idx, 0);
}

int setup_tests(void)
{
    ADD_ALL_TESTS(test_handshake, OSSL_NELEM(sigalgs));
    ADD_ALL_TESTS(test_handshake_not_offered, OSSL_NELEM(sigalgs));
    return 1;
}
