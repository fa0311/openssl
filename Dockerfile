# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# OpenSSL with the EDINMU algorithms, see README-INMU.md:
#
#   docker build -t openssl-inmu .
#   docker run --rm openssl-inmu list -signature-algorithms

FROM debian:bookworm-slim AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential perl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN ./config --prefix=/opt/openssl-inmu --openssldir=/opt/openssl-inmu/ssl \
        --libdir=lib '-Wl,-rpath,$(LIBRPATH)' no-docs \
    && make -s -j"$(nproc)" \
    && make test TESTS='test_edinmu test_evp' \
    && make -s install_sw install_ssldirs

FROM debian:bookworm-slim
COPY --from=build /opt/openssl-inmu /opt/openssl-inmu
ENV PATH=/opt/openssl-inmu/bin:$PATH
WORKDIR /work
ENTRYPOINT ["openssl"]
CMD ["version", "-a"]
