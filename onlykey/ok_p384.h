/*
 * ok_p384.h - NIST P-384 keys and ECDSA signatures for OnlyKey.
 *
 * Copyright (c) 2026, CryptoTrust LLC. All rights reserved.
 * Licensed under the same terms as the rest of the OnlyKey firmware
 * (see okcore.cpp).
 *
 * The curve arithmetic is BearSSL's (utility/bearssl_src, MIT license); the
 * rest of the firmware only uses the functions below, so the library behind
 * them can change without touching the callers.
 */
#ifndef OK_P384_H
#define OK_P384_H

#include <stddef.h>
#include <stdint.h>

#define OK_P384_SIZE 48

#ifdef __cplusplus
extern "C" {
#endif

/* 1 when priv (big-endian) is a usable private key: 0 < priv < group order. */
int ok_p384_valid_key(const uint8_t priv[OK_P384_SIZE]);

/* Public point for priv, as big-endian X and Y. Returns 0 on success. */
int ok_p384_public_key(const uint8_t priv[OK_P384_SIZE], uint8_t x[OK_P384_SIZE], uint8_t y[OK_P384_SIZE]);

/* ECDSA over a SHA-384 digest. rs receives R || S, 48 bytes each, big-endian.
 * The nonce is deterministic (RFC 6979 with HMAC-SHA-384). Returns 0 on success. */
int ok_p384_sign(const uint8_t priv[OK_P384_SIZE], const uint8_t hash[OK_P384_SIZE], uint8_t rs[2 * OK_P384_SIZE]);

/* SHA-384 of a || b (either part may be empty). */
void ok_sha384_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[OK_P384_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* OK_P384_H */
