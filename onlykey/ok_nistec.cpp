/*
 * ok_nistec.cpp - NIST P-384 and P-521 keys and ECDSA signatures for OnlyKey.
 *
 * Copyright (c) 2026, CryptoTrust LLC. All rights reserved.
 * Licensed under the same terms as the rest of the OnlyKey firmware
 * (see okcore.cpp).
 *
 * Curve arithmetic: BearSSL's generic prime-curve engine (utility/bearssl_src).
 * Hashing: the firmware's own SHA-512/384, handed to BearSSL through the small
 * hash classes below so no second SHA-2 is linked.
 */
#include <string.h>

#include "ok_nistec.h"
#include "SHA512.h"

extern "C" {
#include "utility/bearssl_src/bearssl_hash.h"
#include "utility/bearssl_src/bearssl_ec.h"
}

/* ---- SHA-384 and SHA-512 for BearSSL, running on the Crypto library ----
 *
 * The context is BearSSL's own layout for these hashes (chaining value, byte
 * count, partial block), so it fits everywhere BearSSL stores a hash context.
 * Blocks are compressed by a short-lived Crypto SHA512 object.
 */
extern "C" {
static void okh_init384(const br_hash_class **ctx);
static void okh_init512(const br_hash_class **ctx);
static void okh_update(const br_hash_class **ctx, const void *data, size_t len);
static void okh_out(const br_hash_class *const *ctx, void *dst);
static uint64_t okh_state(const br_hash_class *const *ctx, void *dst);
static void okh_set_state(const br_hash_class **ctx, const void *stb, uint64_t count);
}

static const br_hash_class ok_sha384_class = {
    sizeof(br_sha384_context),
    BR_HASHDESC_ID(br_sha384_ID) | BR_HASHDESC_OUT(48) | BR_HASHDESC_STATE(64) | BR_HASHDESC_LBLEN(7) |
        BR_HASHDESC_MD_PADDING | BR_HASHDESC_MD_PADDING_BE | BR_HASHDESC_MD_PADDING_128,
    &okh_init384,
    &okh_update,
    &okh_out,
    &okh_state,
    &okh_set_state
};

static const br_hash_class ok_sha512_class = {
    sizeof(br_sha512_context),
    BR_HASHDESC_ID(br_sha512_ID) | BR_HASHDESC_OUT(64) | BR_HASHDESC_STATE(64) | BR_HASHDESC_LBLEN(7) |
        BR_HASHDESC_MD_PADDING | BR_HASHDESC_MD_PADDING_BE | BR_HASHDESC_MD_PADDING_128,
    &okh_init512,
    &okh_update,
    &okh_out,
    &okh_state,
    &okh_set_state
};

static void okh_init384(const br_hash_class **ctx) {
    br_sha384_context *c = (br_sha384_context *)(void *)ctx;
    SHA512 h;
    h.resetSHA384();
    h.getState(c->val);
    c->count = 0;
    c->vtable = &ok_sha384_class;
}

static void okh_init512(const br_hash_class **ctx) {
    br_sha384_context *c = (br_sha384_context *)(void *)ctx;
    SHA512 h;
    h.reset();
    h.getState(c->val);
    c->count = 0;
    c->vtable = &ok_sha512_class;
}

static void okh_update(const br_hash_class **ctx, const void *data, size_t len) {
    br_sha384_context *c = (br_sha384_context *)(void *)ctx;
    const uint8_t *d = (const uint8_t *)data;
    size_t have = (size_t)c->count & 127;

    c->count += len;
    if (have + len < 128) {
        memcpy(c->buf + have, d, len);
        return;
    }
    /* Compress every whole block; keep the remainder for later. */
    size_t tail = (have + len) & 127;
    SHA512 h;
    h.setState(c->val, 0);
    h.update(c->buf, have);
    h.update(d, len - tail);
    h.getState(c->val);
    memcpy(c->buf, d + len - tail, tail);
}

static void okh_out(const br_hash_class *const *ctx, void *dst) {
    const br_sha384_context *c = (const br_sha384_context *)(const void *)ctx;
    size_t have = (size_t)c->count & 127;
    SHA512 h;
    h.setState(c->val, c->count - have);
    h.update(c->buf, have);
    h.finalize(dst, c->vtable == &ok_sha384_class ? 48 : 64);
}

static uint64_t okh_state(const br_hash_class *const *ctx, void *dst) {
    const br_sha384_context *c = (const br_sha384_context *)(const void *)ctx;
    memcpy(dst, c->val, sizeof c->val);
    return c->count;
}

static void okh_set_state(const br_hash_class **ctx, const void *stb, uint64_t count) {
    br_sha384_context *c = (br_sha384_context *)(void *)ctx;
    memcpy(c->val, stb, sizeof c->val);
    c->count = count;
}

/* ---- curves ---- */

static int curve_id(int size) {
    if (size == OK_P384_SIZE) return BR_EC_secp384r1;
    if (size == OK_P521_SIZE) return BR_EC_secp521r1;
    return 0;
}

extern "C" int ok_nist_hash_size(int size) {
    if (size == OK_P384_SIZE) return 48;
    if (size == OK_P521_SIZE) return 64;
    return 0;
}

extern "C" int ok_nist_valid_key(int size, const uint8_t *priv) {
    int curve = curve_id(size);
    if (!curve) return 0;
    size_t nlen = 0;
    const unsigned char *n = br_ec_prime_i31.order(curve, &nlen);
    if (nlen != (size_t)size) return 0;
    /* constant-time: nonzero, and priv < n (big-endian borrow chain) */
    unsigned nz = 0;
    int borrow = 0;
    for (int i = size - 1; i >= 0; i--) {
        nz |= priv[i];
        borrow = ((int)priv[i] - (int)n[i] - borrow) < 0 ? 1 : 0;
    }
    return (nz != 0) & borrow;
}

extern "C" int ok_nist_public_key(int size, const uint8_t *priv, uint8_t *x, uint8_t *y) {
    unsigned char point[1 + 2 * OK_NIST_MAX_SIZE];
    unsigned char k[OK_NIST_MAX_SIZE];
    br_ec_private_key sk;

    if (!ok_nist_valid_key(size, priv)) return -1;
    memcpy(k, priv, size);
    sk.curve = curve_id(size);
    sk.x = k;
    sk.xlen = size;
    size_t len = br_ec_compute_pub(&br_ec_prime_i31, 0, point, &sk);
    memset(k, 0, sizeof k);
    if (len != (size_t)(1 + 2 * size) || point[0] != 0x04) return -1;
    memcpy(x, point + 1, size);
    memcpy(y, point + 1 + size, size);
    return 0;
}

extern "C" int ok_nist_sign(int size, const uint8_t *priv, const uint8_t *hash, uint8_t *rs) {
    unsigned char k[OK_NIST_MAX_SIZE];
    br_ec_private_key sk;

    if (!ok_nist_valid_key(size, priv)) return -1;
    memcpy(k, priv, size);
    sk.curve = curve_id(size);
    sk.x = k;
    sk.xlen = size;
    size_t len = br_ecdsa_i31_sign_raw(&br_ec_prime_i31,
        size == OK_P384_SIZE ? &ok_sha384_class : &ok_sha512_class, hash, &sk, rs);
    memset(k, 0, sizeof k);
    return len == (size_t)(2 * size) ? 0 : -1;
}

extern "C" void ok_nist_hash(int size, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t *out) {
    SHA512 h;
    if (size == OK_P384_SIZE) {
        h.resetSHA384();
    }
    if (alen) h.update(a, alen);
    if (blen) h.update(b, blen);
    h.finalize(out, ok_nist_hash_size(size));
}
