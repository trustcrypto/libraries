/*
 * SHA-256 / SHA-224 for mbedtls, backed by the Crypto library's SHA256 class
 * (implementation in onlykey/ok_crypto_shims.cpp). Selected by MBEDTLS_SHA256_ALT.
 */
#ifndef MBEDTLS_SHA256_ALT_H
#define MBEDTLS_SHA256_ALT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct
{
    uint64_t obj[16];   /* holds a Crypto SHA256 object (size checked in the .cpp) */
    int is224;          /* 0 => SHA-256, else SHA-224 */
}
mbedtls_sha256_context;

void mbedtls_sha256_init( mbedtls_sha256_context *ctx );
void mbedtls_sha256_free( mbedtls_sha256_context *ctx );
void mbedtls_sha256_clone( mbedtls_sha256_context *dst,
                           const mbedtls_sha256_context *src );
void mbedtls_sha256_starts( mbedtls_sha256_context *ctx, int is224 );
void mbedtls_sha256_update( mbedtls_sha256_context *ctx, const unsigned char *input,
                    size_t ilen );
void mbedtls_sha256_finish( mbedtls_sha256_context *ctx, unsigned char output[32] );
void mbedtls_sha256_process( mbedtls_sha256_context *ctx, const unsigned char data[64] );

#ifdef __cplusplus
}
#endif

#endif /* MBEDTLS_SHA256_ALT_H */
