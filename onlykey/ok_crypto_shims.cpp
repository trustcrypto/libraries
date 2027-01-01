/*
 * One implementation per algorithm: these entry points keep their existing
 * names and behaviour, but all run on the Crypto library.
 *
 *  - mbedtls SHA-256/224 and SHA-512/384 (MBEDTLS_SHA256_ALT / MBEDTLS_SHA512_ALT)
 *  - the sha256 library API (sha256_init / sha256_update / sha256_final)
 *  - TweetNaCl's crypto_scalarmult (X25519, RFC 7748 scalar clamping)
 *  - Yubico OTP AES-128 block encrypt/decrypt
 */
#include <new>
#include <string.h>
#include <stdint.h>

#include "SHA256_2.h"
#include "SHA512.h"
#include "Curve25519.h"
#include "AES.h"

#include "sha256_alt.h"  /* mbedtls context + prototypes (avoids sha512.h vs SHA512.h on case-insensitive disks) */
#include "sha512_alt.h"
#include "sha256.h"

#define OK_STATIC_ASSERT(cond, name) typedef char ok_static_assert_##name[(cond) ? 1 : -1]

OK_STATIC_ASSERT(sizeof(((mbedtls_sha512_context *)0)->obj) >= sizeof(SHA512), sha512_ctx_size);
OK_STATIC_ASSERT(sizeof(((mbedtls_sha256_context *)0)->obj) >= sizeof(SHA256), sha256_ctx_size);
OK_STATIC_ASSERT(sizeof(SHA256_CTX) >= sizeof(SHA256), sha256_lib_ctx_size);

static inline SHA512 *sha512_of(mbedtls_sha512_context *ctx) { return reinterpret_cast<SHA512 *>(ctx->obj); }
static inline SHA256 *sha256_of(mbedtls_sha256_context *ctx) { return reinterpret_cast<SHA256 *>(ctx->obj); }
static inline SHA256 *sha256_of(SHA256_CTX *ctx) { return reinterpret_cast<SHA256 *>(ctx->obj); }

extern "C" {

/* ---- mbedtls SHA-512 / SHA-384 ---- */

void mbedtls_sha512_init(mbedtls_sha512_context *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    new (ctx->obj) SHA512();
}

void mbedtls_sha512_free(mbedtls_sha512_context *ctx)
{
    if (ctx == NULL)
        return;
    sha512_of(ctx)->clear();
    memset(ctx, 0, sizeof(*ctx));
}

void mbedtls_sha512_clone(mbedtls_sha512_context *dst, const mbedtls_sha512_context *src)
{
    memcpy(dst, src, sizeof(*dst));
}

void mbedtls_sha512_starts(mbedtls_sha512_context *ctx, int is384)
{
    ctx->is384 = is384;
    if (is384)
        sha512_of(ctx)->resetSHA384();
    else
        sha512_of(ctx)->reset();
}

void mbedtls_sha512_update(mbedtls_sha512_context *ctx, const unsigned char *input, size_t ilen)
{
    sha512_of(ctx)->update(input, ilen);
}

void mbedtls_sha512_finish(mbedtls_sha512_context *ctx, unsigned char output[64])
{
    sha512_of(ctx)->finalize(output, ctx->is384 ? 48 : 64);
}

/* Only reachable through mbedtls_md_process()/HMAC, which the firmware does not use. */
void mbedtls_sha512_process(mbedtls_sha512_context *ctx, const unsigned char data[128])
{
    sha512_of(ctx)->update(data, 128);
}

/* ---- mbedtls SHA-256 / SHA-224 ---- */

void mbedtls_sha256_init(mbedtls_sha256_context *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    new (ctx->obj) SHA256();
}

void mbedtls_sha256_free(mbedtls_sha256_context *ctx)
{
    if (ctx == NULL)
        return;
    sha256_of(ctx)->clear();
    memset(ctx, 0, sizeof(*ctx));
}

void mbedtls_sha256_clone(mbedtls_sha256_context *dst, const mbedtls_sha256_context *src)
{
    memcpy(dst, src, sizeof(*dst));
}

void mbedtls_sha256_starts(mbedtls_sha256_context *ctx, int is224)
{
    ctx->is224 = is224;
    if (is224)
        sha256_of(ctx)->resetSHA224();
    else
        sha256_of(ctx)->reset();
}

void mbedtls_sha256_update(mbedtls_sha256_context *ctx, const unsigned char *input, size_t ilen)
{
    sha256_of(ctx)->update(input, ilen);
}

void mbedtls_sha256_finish(mbedtls_sha256_context *ctx, unsigned char output[32])
{
    sha256_of(ctx)->finalize(output, ctx->is224 ? 28 : 32);
}

/* Only reachable through mbedtls_md_process()/HMAC, which the firmware does not use. */
void mbedtls_sha256_process(mbedtls_sha256_context *ctx, const unsigned char data[64])
{
    sha256_of(ctx)->update(data, 64);
}

/* ---- sha256 library API ---- */

void sha256_init(SHA256_CTX *ctx)
{
    new (ctx->obj) SHA256();
}

void sha256_update(SHA256_CTX *ctx, const unsigned char data[], size_t len)
{
    sha256_of(ctx)->update(data, len);
}

void sha256_final(SHA256_CTX *ctx, unsigned char hash[])
{
    sha256_of(ctx)->finalize(hash, 32);
}

/* ---- X25519 for TweetNaCl's crypto_scalarmult ---- */

int ok_x25519_scalarmult(uint8_t q[32], const uint8_t n[32], const uint8_t p[32])
{
    uint8_t z[32];
    memcpy(z, n, 32);
    z[31] = (n[31] & 127) | 64;   /* same scalar clamping as TweetNaCl */
    z[0] &= 248;
    Curve25519::eval(q, z, p);    /* result is written even for low-order points, as before */
    memset(z, 0, sizeof(z));
    return 0;
}

/* ---- AES-128 block for Yubico OTP ---- */

void ok_aes128_encrypt_block(uint8_t *state, const uint8_t *key)
{
    AES128 aes;
    aes.setKey(key, 16);
    aes.encryptBlock(state, state);
    aes.clear();
}

void ok_aes128_decrypt_block(uint8_t *state, const uint8_t *key)
{
    AES128 aes;
    aes.setKey(key, 16);
    aes.decryptBlock(state, state);
    aes.clear();
}

} /* extern "C" */
