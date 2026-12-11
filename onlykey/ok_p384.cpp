/*
 * ok_p384.cpp - NIST P-384 keys and ECDSA signatures for OnlyKey.
 *
 * Copyright (c) 2026, CryptoTrust LLC. All rights reserved.
 * Licensed under the same terms as the rest of the OnlyKey firmware
 * (see okcore.cpp).
 *
 * Curve arithmetic: BearSSL's generic prime-curve engine (utility/bearssl_src).
 * Hashing: the firmware's own SHA-512/384, handed to BearSSL through the small
 * hash class below so no second SHA-2 is linked.
 */
#include <string.h>

#include "ok_p384.h"
#include "SHA512.h"

extern "C" {
#include "utility/bearssl_src/bearssl_hash.h"
#include "utility/bearssl_src/bearssl_ec.h"
}

/* ---- SHA-384 for BearSSL, running on the Crypto library ----
 *
 * The context is BearSSL's own br_sha384_context layout (chaining value, byte
 * count, partial block), so it fits everywhere BearSSL stores a hash context.
 * Blocks are compressed by a short-lived Crypto SHA512 object.
 */
extern "C" {
static void okh_init(const br_hash_class **ctx);
static void okh_update(const br_hash_class **ctx, const void *data, size_t len);
static void okh_out(const br_hash_class *const *ctx, void *dst);
static uint64_t okh_state(const br_hash_class *const *ctx, void *dst);
static void okh_set_state(const br_hash_class **ctx, const void *stb, uint64_t count);
}

static const br_hash_class ok_sha384_class = {
    sizeof(br_sha384_context),
    BR_HASHDESC_ID(br_sha384_ID) | BR_HASHDESC_OUT(48) | BR_HASHDESC_STATE(64) | BR_HASHDESC_LBLEN(7) |
        BR_HASHDESC_MD_PADDING | BR_HASHDESC_MD_PADDING_BE | BR_HASHDESC_MD_PADDING_128,
    &okh_init,
    &okh_update,
    &okh_out,
    &okh_state,
    &okh_set_state
};

static void okh_init(const br_hash_class **ctx) {
    br_sha384_context *c = (br_sha384_context *)(void *)ctx;
    SHA512 h;
    h.resetSHA384();
    h.getState(c->val);
    c->count = 0;
    c->vtable = &ok_sha384_class;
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
    h.finalize(dst, 48);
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

/* ---- P-384 ---- */

extern "C" int ok_p384_valid_key(const uint8_t priv[OK_P384_SIZE]) {
    size_t nlen = 0;
    const unsigned char *n = br_ec_prime_i15.order(BR_EC_secp384r1, &nlen);
    if (nlen != OK_P384_SIZE) return 0;
    /* constant-time: nonzero, and priv < n (big-endian borrow chain) */
    unsigned nz = 0;
    int borrow = 0;
    for (int i = OK_P384_SIZE - 1; i >= 0; i--) {
        nz |= priv[i];
        borrow = ((int)priv[i] - (int)n[i] - borrow) < 0 ? 1 : 0;
    }
    return (nz != 0) & borrow;
}

extern "C" int ok_p384_public_key(const uint8_t priv[OK_P384_SIZE], uint8_t x[OK_P384_SIZE], uint8_t y[OK_P384_SIZE]) {
    unsigned char point[1 + 2 * OK_P384_SIZE];
    unsigned char k[OK_P384_SIZE];
    br_ec_private_key sk;

    if (!ok_p384_valid_key(priv)) return -1;
    memcpy(k, priv, sizeof k);
    sk.curve = BR_EC_secp384r1;
    sk.x = k;
    sk.xlen = sizeof k;
    size_t len = br_ec_compute_pub(&br_ec_prime_i15, 0, point, &sk);
    memset(k, 0, sizeof k);
    if (len != sizeof point || point[0] != 0x04) return -1;
    memcpy(x, point + 1, OK_P384_SIZE);
    memcpy(y, point + 1 + OK_P384_SIZE, OK_P384_SIZE);
    return 0;
}

extern "C" int ok_p384_sign(const uint8_t priv[OK_P384_SIZE], const uint8_t hash[OK_P384_SIZE], uint8_t rs[2 * OK_P384_SIZE]) {
    unsigned char k[OK_P384_SIZE];
    br_ec_private_key sk;

    if (!ok_p384_valid_key(priv)) return -1;
    memcpy(k, priv, sizeof k);
    sk.curve = BR_EC_secp384r1;
    sk.x = k;
    sk.xlen = sizeof k;
    size_t len = br_ecdsa_i15_sign_raw(&br_ec_prime_i15, &ok_sha384_class, hash, &sk, rs);
    memset(k, 0, sizeof k);
    return len == 2 * OK_P384_SIZE ? 0 : -1;
}

extern "C" void ok_sha384_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[OK_P384_SIZE]) {
    SHA512 h;
    h.resetSHA384();
    if (alen) h.update(a, alen);
    if (blen) h.update(b, blen);
    h.finalize(out, OK_P384_SIZE);
}
