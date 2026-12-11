/*
 * ok_bearssl.c - the BearSSL sources OnlyKey uses, built as one unit.
 *
 * bearssl_src/ holds unmodified files from BearSSL (https://bearssl.org, MIT
 * license, see bearssl_src/LICENSE.txt), taken from the OnlyKey fork
 * https://github.com/trustcrypto/BearSSL at commit 7bea48e. Only the files listed here are
 * compiled: the generic prime-curve engine (P-256 / P-384 / P-521), ECDSA
 * signing with RFC 6979 nonces, HMAC and HMAC-DRBG. The hash functions come
 * from the firmware's own SHA-2 (see ok_p384.cpp), so BearSSL's are not built.
 */
#if defined(__arm__) && defined(__thumb__) && !defined(BR_ARMEL_CORTEXM_GCC)
#define BR_ARMEL_CORTEXM_GCC 1
#endif

#include "bearssl_src/ccopy.c"

#include "bearssl_src/i15_add.c"
#include "bearssl_src/i15_bitlen.c"
#include "bearssl_src/i15_decmod.c"
#include "bearssl_src/i15_decode.c"
#include "bearssl_src/i15_encode.c"
#include "bearssl_src/i15_fmont.c"
#include "bearssl_src/i15_iszero.c"
#include "bearssl_src/i15_modpow.c"
#include "bearssl_src/i15_montmul.c"
#include "bearssl_src/i15_muladd.c"
#include "bearssl_src/i15_ninv15.c"
#include "bearssl_src/i15_rshift.c"
#include "bearssl_src/i15_sub.c"
#include "bearssl_src/i15_tmont.c"

#include "bearssl_src/hmac.c"
#include "bearssl_src/hmac_drbg.c"

#include "bearssl_src/ec_secp256r1.c"
#include "bearssl_src/ec_secp384r1.c"
#include "bearssl_src/ec_secp521r1.c"
#include "bearssl_src/ec_pubkey.c"
#include "bearssl_src/ecdsa_i15_bits.c"
#include "bearssl_src/ecdsa_i15_sign_raw.c"
/* Last: it defines short macro names (t1, t2, ...) that must not reach the files above. */
#include "bearssl_src/ec_prime_i15.c"
