/*
 * ok_bearssl.c - the BearSSL sources OnlyKey uses, built as one unit.
 *
 * bearssl_src/ holds unmodified files from BearSSL (https://bearssl.org, MIT
 * license, see bearssl_src/LICENSE.txt), taken from the OnlyKey fork
 * https://github.com/trustcrypto/BearSSL at commit 7bea48e. Only the files
 * listed here are compiled: the generic prime-curve engine (P-256 / P-384 /
 * P-521), ECDSA signing with RFC 6979 nonces, HMAC and HMAC-DRBG. The hash
 * functions come from the firmware's own SHA-2 (see ok_nistec.cpp), so
 * BearSSL's are not built.
 *
 * The "i31" big-integer code is used: 31-bit limbs with 32x32->64
 * multiplications, which is BearSSL's default choice for CPUs with a fast
 * multiplier such as the Cortex-M4.
 */
#include "bearssl_src/inner.h"

/*
 * A point multiplication takes thousands of Montgomery multiplications. Every
 * 256 of them ok_crypto_yield() is called, so the firmware can keep a waiting
 * host informed during a long signature. The BearSSL file itself is untouched:
 * its function is compiled under another name and wrapped here.
 */
void ok_crypto_yield(void);
__attribute__((weak)) void ok_crypto_yield(void) {}

#define br_i31_montymul ok_br_i31_montymul_raw
void ok_br_i31_montymul_raw(uint32_t *d, const uint32_t *x, const uint32_t *y,
    const uint32_t *m, uint32_t m0i);
#include "bearssl_src/i31_montmul.c"
#undef br_i31_montymul

void br_i31_montymul(uint32_t *d, const uint32_t *x, const uint32_t *y,
    const uint32_t *m, uint32_t m0i) {
    static unsigned char calls;
    if (++calls == 0) {
        ok_crypto_yield();
    }
    ok_br_i31_montymul_raw(d, x, y, m, m0i);
}

#include "bearssl_src/ccopy.c"

#include "bearssl_src/i31_add.c"
#include "bearssl_src/i31_bitlen.c"
#include "bearssl_src/i31_decmod.c"
#include "bearssl_src/i31_decode.c"
#include "bearssl_src/i31_encode.c"
#include "bearssl_src/i31_fmont.c"
#include "bearssl_src/i31_iszero.c"
#include "bearssl_src/i31_modpow.c"
#include "bearssl_src/i31_muladd.c"
#include "bearssl_src/i31_ninv31.c"
#include "bearssl_src/i31_rshift.c"
#include "bearssl_src/i31_sub.c"
#include "bearssl_src/i31_tmont.c"
#include "bearssl_src/i32_div32.c"

#include "bearssl_src/hmac.c"
#include "bearssl_src/hmac_drbg.c"

#include "bearssl_src/ec_secp256r1.c"
#include "bearssl_src/ec_secp384r1.c"
#include "bearssl_src/ec_secp521r1.c"
#include "bearssl_src/ec_pubkey.c"
#include "bearssl_src/ecdsa_i31_bits.c"
#include "bearssl_src/ecdsa_i31_sign_raw.c"
/* Last: it defines short macro names (t1, t2, ...) that must not reach the files above. */
#include "bearssl_src/ec_prime_i31.c"
