/*
 * ok_nistec.h - NIST P-384 and P-521 keys and ECDSA signatures for OnlyKey.
 *
 * Copyright (c) 2026, CryptoTrust LLC. All rights reserved.
 * Licensed under the same terms as the rest of the OnlyKey firmware
 * (see okcore.cpp).
 *
 * The curve arithmetic is BearSSL's (utility/bearssl_src, MIT license); the
 * rest of the firmware only uses the functions below, so the library behind
 * them can change without touching the callers.
 *
 * A curve is named by the size of its coordinates in bytes: OK_P384_SIZE or
 * OK_P521_SIZE. Private keys, X and Y are big-endian and exactly that long.
 * P-384 signs SHA-384 digests (48 bytes), P-521 signs SHA-512 digests (64).
 */
#ifndef OK_NISTEC_H
#define OK_NISTEC_H

#include <stddef.h>
#include <stdint.h>

#define OK_P384_SIZE 48
#define OK_P521_SIZE 66
#define OK_NIST_MAX_SIZE OK_P521_SIZE
#define OK_NIST_MAX_HASH 64

#ifdef __cplusplus
extern "C" {
#endif

/* Digest length used with the curve: 48 for P-384, 64 for P-521, 0 if unknown. */
int ok_nist_hash_size(int size);

/* 1 when priv is a usable private key: 0 < priv < group order. */
int ok_nist_valid_key(int size, const uint8_t *priv);

/* Public point for priv. Returns 0 on success. */
int ok_nist_public_key(int size, const uint8_t *priv, uint8_t *x, uint8_t *y);

/* ECDSA over the curve's digest. rs receives R || S, size bytes each.
 * The nonce is deterministic (RFC 6979). Returns 0 on success. */
int ok_nist_sign(int size, const uint8_t *priv, const uint8_t *hash, uint8_t *rs);

/* The curve's digest of a || b (either part may be empty). */
void ok_nist_hash(int size, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif /* OK_NISTEC_H */
