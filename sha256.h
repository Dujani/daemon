/* cSploit - a simple penetration testing suite
 * Copyright (C) 2014  Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This SHA-256/HMAC implementation was written from FIPS 180-4 and
 * RFC 2104 for this project so the daemon and its client need no new
 * crypto dependency.  It is not constant-time with respect to the
 * message (only the final MAC comparison is, see csploit_ct_equal()).
 */
#ifndef CSPLOIT_SHA256_H
#define CSPLOIT_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define CSPLOIT_SHA256_DIGEST_LEN 32
#define CSPLOIT_SHA256_BLOCK_LEN 64

typedef struct csploit_sha256_ctx {
  uint32_t state[8];
  uint64_t bitlen;
  unsigned char data[CSPLOIT_SHA256_BLOCK_LEN];
  uint32_t datalen;
} csploit_sha256_ctx;

void csploit_sha256_init(csploit_sha256_ctx *ctx);
void csploit_sha256_update(csploit_sha256_ctx *ctx, const unsigned char *data,
                           size_t len);
void csploit_sha256_final(csploit_sha256_ctx *ctx,
                          unsigned char out[CSPLOIT_SHA256_DIGEST_LEN]);

/* HMAC-SHA256 (RFC 2104) over up to three message parts; any part may be
 * NULL when its length is 0.  The key is never modified. */
void csploit_hmac_sha256(const unsigned char *key, size_t key_len,
                         const unsigned char *part1, size_t part1_len,
                         const unsigned char *part2, size_t part2_len,
                         const unsigned char *part3, size_t part3_len,
                         unsigned char out[CSPLOIT_SHA256_DIGEST_LEN]);

/* Constant-time equality for fixed-length MACs.  Returns 1 if equal. */
int csploit_ct_equal(const unsigned char *a, const unsigned char *b, size_t len);

/* Best-effort secure zeroing that the compiler may not optimise away. */
void csploit_secure_zero(void *ptr, size_t len);

#endif
