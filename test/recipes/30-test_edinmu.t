#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT srctop_file);
use OpenSSL::Test::Utils;

setup("test_edinmu");

plan skip_all => 'The edinmu algorithms are not supported in this build'
    if disabled('edinmu');

# The names of the algorithms, and the one that "openssl req" defaults to
my @algs;
{
    open my $fh, '<', srctop_file('include', 'internal', 'edinmu_algs.h')
        or die $!;
    while (<$fh>) {
        push @algs, $1 if /^\s+X\(ed\d+, "(ED\d+)", "[\d.]+"\)/;
    }
    close $fh;
}
my $default;
{
    open my $fh, '<', srctop_file('apps', 'req.c') or die $!;
    while (<$fh>) {
        $default = $1 if /^#define DEFAULT_KEY_ALGORITHM "(ED\d+)"/;
    }
    close $fh;
}

plan tests => 2 + 11 * @algs + 3;

ok(run(test(["edinmu_test"])), "running edinmu_test");

SKIP: {
    # TLS 1.3 needs a key share group, and they all need EC or DH
    skip "TLS 1.3 is not usable in this build", 1
        if disabled('tls1_3') || (disabled('ec') && disabled('dh'));
    ok(run(test(["edinmu_tls_test"])), "running edinmu_tls_test");
}

my $msg = srctop_file('test', 'recipes', '30-test_edinmu.t');

foreach my $alg (@algs) {
    my ($key, $pub, $enc, $sig, $cert) =
        map { "$alg-$_" } qw(key.pem pub.pem enc.pem sig.bin cert.pem);

    ok(run(app(['openssl', 'genpkey', '-algorithm', $alg, '-out', $key])),
       "$alg: generate a key");
    ok(run(app(['openssl', 'pkey', '-in', $key, '-check', '-pubcheck',
                '-noout'])),
       "$alg: the key is consistent");
    ok(grep(/^$alg Private-Key:$/,
            run(app(['openssl', 'pkey', '-in', $key, '-text', '-noout']),
                capture => 1)),
       "$alg: the key prints under its name");
    ok(run(app(['openssl', 'pkey', '-in', $key, '-pubout', '-out', $pub])),
       "$alg: extract the public key");
    ok(run(app(['openssl', 'pkcs8', '-topk8', '-in', $key, '-out', $enc,
                '-passout', 'pass:yarimasune']))
       && run(app(['openssl', 'pkey', '-in', $enc, '-noout',
                   '-passin', 'pass:yarimasune'])),
       "$alg: the key survives an encrypted PKCS#8 structure");
    ok(run(app(['openssl', 'pkeyutl', '-sign', '-inkey', $key, '-rawin',
                '-in', $msg, '-out', $sig])),
       "$alg: sign");
    ok(run(app(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', $pub,
                '-rawin', '-in', $msg, '-sigfile', $sig])),
       "$alg: verify with the public key");
    ok(!run(app(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', $pub,
                 '-rawin', '-in', $key, '-sigfile', $sig])),
       "$alg: a different message does not verify");
    ok(run(app(['openssl', 'req', '-new', '-x509', '-key', $key,
                '-subj', '/CN=localhost', '-days', '1', '-out', $cert])),
       "$alg: self-sign a certificate");
    ok(grep(/Signature Algorithm: $alg$/,
            run(app(['openssl', 'x509', '-in', $cert, '-text', '-noout']),
                capture => 1)),
       "$alg: the certificate names its signature algorithm");
    ok(run(app(['openssl', 'verify', '-auth_level', '0', '-CAfile', $cert,
                $cert])),
       "$alg: the certificate verifies");
}

ok(defined $default && grep(/^$default$/, @algs),
   "the default of req is one of the algorithms");
ok(run(app(['openssl', 'req', '-new', '-x509', '-noenc',
            '-subj', '/CN=localhost', '-days', '1',
            '-keyout', 'default-key.pem', '-out', 'default-cert.pem'])),
   "req generates a key when it is not told which kind");
ok(grep(/^$default Private-Key:$/,
        run(app(['openssl', 'pkey', '-in', 'default-key.pem', '-text',
                 '-noout']), capture => 1)),
   "and that key is of the default type");
