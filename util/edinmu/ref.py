#!/usr/bin/env python3
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html
"""A second implementation of the edinmu signature scheme.

It shares no code with crypto/edinmu/edinmu.c: affine coordinates, Python
integers and hashlib. gen.py uses it to write the known answer tests, so the
two implementations check each other.

Run on its own, it checks itself against the Ed448 test vectors of RFC 8032.
"""

import hashlib


class Curve:
    """x^2 + y^2 = 1 + d x^2 y^2 over GF(p), EdDSA as Ed448 instantiates it"""

    def __init__(self, p, d, order, cofactor_bits, base, dom):
        self.p = p
        self.d = d % p
        self.order = order
        self.cofactor_bits = cofactor_bits
        self.base = base
        self.dom = dom.encode()
        # One bit more than p needs, rounded up to octets, holds a point
        self.keylen = p.bit_length() // 8 + 1
        self.top_bit = p.bit_length() - 1
        assert self.on_curve(base) and self.mul(order, base) == (0, 1)

    def on_curve(self, pt):
        x, y = pt
        return (x * x + y * y - 1 - self.d * x * x * y * y) % self.p == 0

    def add(self, a, b):
        p = self.p
        (x1, y1), (x2, y2) = a, b
        t = self.d * x1 * x2 * y1 * y2
        x3 = (x1 * y2 + x2 * y1) * pow(1 + t, -1, p)
        y3 = (y1 * y2 - x1 * x2) * pow(1 - t, -1, p)
        return (x3 % p, y3 % p)

    def mul(self, k, pt):
        r = (0, 1)
        while k > 0:
            if k & 1:
                r = self.add(r, pt)
            pt = self.add(pt, pt)
            k >>= 1
        return r

    def encode(self, pt):
        x, y = pt
        out = bytearray(y.to_bytes(self.keylen, "little"))
        out[-1] |= (x & 1) << 7
        return bytes(out)

    def hash(self, *parts):
        return hashlib.shake_256(b"".join(parts)).digest(2 * self.keylen)

    def dom_prefix(self, context):
        return self.dom + bytes([0, len(context)]) + context

    def expand(self, priv):
        h = bytearray(self.hash(priv))
        top = self.top_bit // 8
        h[0] &= 0xFF ^ ((1 << self.cofactor_bits) - 1)
        h[top] &= (1 << (self.top_bit % 8)) - 1
        h[top] |= 1 << (self.top_bit % 8)
        for i in range(top + 1, self.keylen):
            h[i] = 0
        return (int.from_bytes(h[:self.keylen], "little"),
                bytes(h[self.keylen:]))

    def public(self, priv):
        s, _ = self.expand(priv)
        return self.encode(self.mul(s, self.base))

    def sign(self, priv, msg, context=b""):
        s, prefix = self.expand(priv)
        pub = self.encode(self.mul(s, self.base))
        dom = self.dom_prefix(context)
        r = int.from_bytes(self.hash(dom, prefix, msg), "little") % self.order
        big_r = self.encode(self.mul(r, self.base))
        k = int.from_bytes(self.hash(dom, big_r, pub, msg), "little")
        big_s = (r + k * s) % self.order
        return big_r + big_s.to_bytes(self.keylen, "little")


ED448 = Curve(
    2**448 - 2**224 - 1,
    -39081,
    2**446 - 0x8335DC163BB124B65129C96FDE933D8D723A70AADC873D6D54A7BB0D,
    2,
    (224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
     298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660),
    "SigEd448",
)


def self_test():
    # RFC 8032 section 7.4: "Blank" and "1 octet (with context)"
    priv = bytes.fromhex(
        "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3"
        "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
    assert ED448.public(priv).hex() == (
        "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
        "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180")
    assert ED448.sign(priv, b"").hex() == (
        "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f"
        "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a"
        "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db"
        "b61149f05a7363268c71d95808ff2e652600")
    priv = bytes.fromhex(
        "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
        "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e")
    assert ED448.sign(priv, b"\x03", bytes.fromhex("666f6f")).hex() == (
        "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2"
        "151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da"
        "1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d"
        "5428407e85dcbc98a49155c13764e66c3c00")
    print("ref.py reproduces the Ed448 test vectors of RFC 8032")


if __name__ == "__main__":
    self_test()
