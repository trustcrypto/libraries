/*
 * SHA-512 / SHA-384 for mbedtls, backed by the Crypto library's SHA512 class
 * (implementation in onlykey/ok_crypto_shims.cpp). Selected by MBEDTLS_SHA512_ALT.
 */
#ifndef MBEDTLS_SHA512_ALT_H
#define MBEDTLS_SHA512_ALT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct
{
    uint64_t obj[29];   /* holds a Crypto SHA512 object (size checked in the .cpp) */
    int is384;          /* 0 => SHA-512, else SHA-384 */
}
mbedtls_sha512_context;

void mbedtls_sha512_init( mbedtls_sha512_context *ctx );
void mbedtls_sha512_free( mbedtls_sha512_context *ctx );
void mbedtls_sha512_clone( mbedtls_sha512_context *dst,
                           const mbedtls_sha512_context *src );
void mbedtls_sha512_starts( mbedtls_sha512_context *ctx, int is384 );
void mbedtls_sha512_update( mbedtls_sha512_context *ctx, const unsigned char *input,
                    size_t ilen );
void mbedtls_sha512_finish( mbedtls_sha512_context *ctx, unsigned char output[64] );

#ifdef __cplusplus
}
#endif

#endif /* MBEDTLS_SHA512_ALT_H */
