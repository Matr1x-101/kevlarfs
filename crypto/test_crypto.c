/*
 * test_crypto.c — round-trip tests for pqcrypt-fs crypto layer
 *
 * Build:
 *   gcc -o test_crypto test_crypto.c crypto.c \
 *       -loqs -lssl -lcrypto -largon2 -I.
 *
 * Run:
 *   ./test_crypto
 *
 * All tests print PASS or FAIL. Exit code 0 = all passed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"

/* -----------------------------------------------------------------------
 * Test helpers
 * --------------------------------------------------------------------- */

static int g_failures = 0;

#define ASSERT(cond, msg)                                           \
    do {                                                            \
        if (!(cond)) {                                              \
            fprintf(stderr, "  FAIL: %s (line %d)\n", msg, __LINE__); \
            g_failures++;                                           \
        } else {                                                    \
            printf("  PASS: %s\n", msg);                           \
        }                                                           \
    } while (0)

#define ASSERT_EQ(err, expected, msg)                               \
    do {                                                            \
        if ((err) != (expected)) {                                  \
            fprintf(stderr, "  FAIL: %s — got %s, expected %s (line %d)\n", \
                msg, pqcrypt_strerror(err),                         \
                pqcrypt_strerror(expected), __LINE__);              \
            g_failures++;                                           \
        } else {                                                    \
            printf("  PASS: %s\n", msg);                           \
        }                                                           \
    } while (0)

/* -----------------------------------------------------------------------
 * Test 1: Key generation
 *
 * Verifies that pqcrypt_keygen produces non-zero keys and that
 * running it twice produces different keys.
 * --------------------------------------------------------------------- */

static void test_keygen(void)
{
    printf("\n[1] Key generation\n");

    uint8_t pub1[PQCRYPT_KEM_PUBLIC_KEY_LEN]  = {0};
    uint8_t priv1[PQCRYPT_KEM_PRIVATE_KEY_LEN] = {0};
    uint8_t pub2[PQCRYPT_KEM_PUBLIC_KEY_LEN]  = {0};
    uint8_t priv2[PQCRYPT_KEM_PRIVATE_KEY_LEN] = {0};

    pqcrypt_err_t err = pqcrypt_keygen(pub1, priv1);
    ASSERT_EQ(err, PQCRYPT_OK, "keygen returns OK");

    /* Keys should be non-zero */
    int pub_nonzero = 0, priv_nonzero = 0;
    for (size_t i = 0; i < PQCRYPT_KEM_PUBLIC_KEY_LEN; i++)
        if (pub1[i]) { pub_nonzero = 1; break; }
    for (size_t i = 0; i < PQCRYPT_KEM_PRIVATE_KEY_LEN; i++)
        if (priv1[i]) { priv_nonzero = 1; break; }

    ASSERT(pub_nonzero,  "public key is non-zero");
    ASSERT(priv_nonzero, "private key is non-zero");

    /* Two key pairs must differ */
    err = pqcrypt_keygen(pub2, priv2);
    ASSERT_EQ(err, PQCRYPT_OK, "second keygen returns OK");
    ASSERT(memcmp(pub1, pub2, PQCRYPT_KEM_PUBLIC_KEY_LEN) != 0,
           "two keygens produce different public keys");

    /* Null parameter rejection */
    err = pqcrypt_keygen(NULL, priv1);
    ASSERT_EQ(err, PQCRYPT_ERR_PARAM, "NULL public_key returns PARAM error");

    err = pqcrypt_keygen(pub1, NULL);
    ASSERT_EQ(err, PQCRYPT_ERR_PARAM, "NULL private_key returns PARAM error");
}

/* -----------------------------------------------------------------------
 * Test 2: Key wrapping round-trip
 *
 * Wraps a private key with a password, then unwraps it and verifies
 * the recovered key matches the original.
 * --------------------------------------------------------------------- */

static void test_key_wrapping(void)
{
    printf("\n[2] Key wrapping / unwrapping\n");

    uint8_t pub[PQCRYPT_KEM_PUBLIC_KEY_LEN];
    uint8_t priv[PQCRYPT_KEM_PRIVATE_KEY_LEN];
    uint8_t salt[PQCRYPT_SALT_LEN];
    uint8_t wrapped[PQCRYPT_WRAPPED_KEY_LEN];
    pqcrypt_keyctx_t *ctx = NULL;

    pqcrypt_err_t err;

    /* Setup */
    err = pqcrypt_keygen(pub, priv);
    ASSERT_EQ(err, PQCRYPT_OK, "keygen for wrap test");

    err = pqcrypt_rand_bytes(salt, PQCRYPT_SALT_LEN);
    ASSERT_EQ(err, PQCRYPT_OK, "salt generation");

    /* Wrap */
    err = pqcrypt_wrap_private_key(priv, "correct-horse-battery-staple",
                                    salt, wrapped);
    ASSERT_EQ(err, PQCRYPT_OK, "wrap private key");

    /* Unwrap with correct password */
    err = pqcrypt_unwrap_private_key(wrapped, "correct-horse-battery-staple",
                                      salt, &ctx);
    ASSERT_EQ(err, PQCRYPT_OK, "unwrap with correct password");
    ASSERT(ctx != NULL, "ctx is non-NULL after unwrap");

    /* The recovered private key must match the original */
    if (ctx) {
        ASSERT(pqcrypt_keyctx_check(ctx, priv),
               "unwrapped private key matches original");
        pqcrypt_keyctx_destroy(ctx);
        ctx = NULL;
    }

    /* Unwrap with WRONG password must fail with AUTH error */
    err = pqcrypt_unwrap_private_key(wrapped, "wrong-password",
                                      salt, &ctx);
    ASSERT_EQ(err, PQCRYPT_ERR_AUTH, "unwrap with wrong password returns AUTH error");
    ASSERT(ctx == NULL, "ctx is NULL after failed unwrap");

    /* Unwrap with WRONG salt must also fail */
    uint8_t bad_salt[PQCRYPT_SALT_LEN];
    memset(bad_salt, 0xAB, PQCRYPT_SALT_LEN);
    err = pqcrypt_unwrap_private_key(wrapped, "correct-horse-battery-staple",
                                      bad_salt, &ctx);
    ASSERT_EQ(err, PQCRYPT_ERR_AUTH, "unwrap with wrong salt returns AUTH error");

    /* Unwrap with corrupted blob must fail */
    uint8_t corrupt[PQCRYPT_WRAPPED_KEY_LEN];
    memcpy(corrupt, wrapped, PQCRYPT_WRAPPED_KEY_LEN);
    corrupt[PQCRYPT_WRAPPED_KEY_LEN / 2] ^= 0xFF;  /* flip bits mid-blob */
    err = pqcrypt_unwrap_private_key(corrupt, "correct-horse-battery-staple",
                                      salt, &ctx);
    ASSERT_EQ(err, PQCRYPT_ERR_AUTH, "unwrap with corrupted blob returns AUTH error");

    pqcrypt_mem_zero(priv, sizeof(priv));
}

/* -----------------------------------------------------------------------
 * Test 3: File encryption / decryption round-trip
 *
 * Encrypts a buffer, decrypts it, verifies the plaintext matches.
 * --------------------------------------------------------------------- */

static void test_file_encrypt_decrypt(void)
{
    printf("\n[3] File encrypt / decrypt round-trip\n");

    uint8_t pub[PQCRYPT_KEM_PUBLIC_KEY_LEN];
    uint8_t priv[PQCRYPT_KEM_PRIVATE_KEY_LEN];
    uint8_t salt[PQCRYPT_SALT_LEN];
    uint8_t wrapped[PQCRYPT_WRAPPED_KEY_LEN];
    pqcrypt_keyctx_t *ctx = NULL;
    pqcrypt_err_t err;

    /* Setup: generate and wrap keypair */
    pqcrypt_keygen(pub, priv);
    pqcrypt_rand_bytes(salt, PQCRYPT_SALT_LEN);
    pqcrypt_wrap_private_key(priv, "testpassword", salt, wrapped);
    pqcrypt_unwrap_private_key(wrapped, "testpassword", salt, &ctx);

    /* Test with a typical file-sized payload */
    static const char *plaintext = "Hello from pqcrypt-fs! This is a test file "
                                    "with some content to encrypt and decrypt. "
                                    "ML-KEM + AES-256-GCM working correctly.";
    size_t pt_len = strlen(plaintext);

    uint8_t kem_ct[PQCRYPT_KEM_CIPHERTEXT_LEN];
    uint8_t iv[PQCRYPT_AES_IV_LEN];
    uint8_t *ciphertext = malloc(pt_len);
    uint8_t tag[PQCRYPT_AES_TAG_LEN];
    uint8_t *recovered = malloc(pt_len);

    /* Encrypt */
    err = pqcrypt_file_encrypt(pub, (const uint8_t *)plaintext, pt_len,
                                kem_ct, iv, ciphertext, tag);
    ASSERT_EQ(err, PQCRYPT_OK, "file encrypt returns OK");

    /* Ciphertext must differ from plaintext */
    ASSERT(memcmp(plaintext, ciphertext, pt_len) != 0,
           "ciphertext differs from plaintext");

    /* Decrypt */
    err = pqcrypt_file_decrypt(ctx, kem_ct, iv, ciphertext, pt_len,
                                tag, recovered);
    ASSERT_EQ(err, PQCRYPT_OK, "file decrypt returns OK");

    /* Recovered plaintext must match original */
    ASSERT(memcmp(plaintext, recovered, pt_len) == 0,
           "decrypted plaintext matches original");

    /* ---- Tamper tests ---- */

    /* Flip one byte in ciphertext — tag must fail */
    uint8_t *tampered = malloc(pt_len);
    memcpy(tampered, ciphertext, pt_len);
    tampered[0] ^= 0x01;
    err = pqcrypt_file_decrypt(ctx, kem_ct, iv, tampered, pt_len,
                                tag, recovered);
    ASSERT_EQ(err, PQCRYPT_ERR_AUTH, "tampered ciphertext returns AUTH error");

    /* Flip one byte in tag */
    uint8_t bad_tag[PQCRYPT_AES_TAG_LEN];
    memcpy(bad_tag, tag, PQCRYPT_AES_TAG_LEN);
    bad_tag[0] ^= 0x01;
    err = pqcrypt_file_decrypt(ctx, kem_ct, iv, ciphertext, pt_len,
                                bad_tag, recovered);
    ASSERT_EQ(err, PQCRYPT_ERR_AUTH, "tampered tag returns AUTH error");

    /* Flip one byte in KEM ciphertext — decaps will produce wrong shared
     * secret, so HKDF produces wrong AES key, so GCM tag will fail */
    uint8_t bad_kem_ct[PQCRYPT_KEM_CIPHERTEXT_LEN];
    memcpy(bad_kem_ct, kem_ct, PQCRYPT_KEM_CIPHERTEXT_LEN);
    bad_kem_ct[0] ^= 0x01;
    err = pqcrypt_file_decrypt(ctx, bad_kem_ct, iv, ciphertext, pt_len,
                                tag, recovered);
    ASSERT(err != PQCRYPT_OK,
           "tampered KEM ciphertext causes decrypt to fail");

    free(ciphertext);
    free(recovered);
    free(tampered);
    pqcrypt_keyctx_destroy(ctx);
    pqcrypt_mem_zero(priv, sizeof(priv));
}

/* -----------------------------------------------------------------------
 * Test 4: Empty file
 *
 * GCM must handle zero-length plaintext correctly.
 * --------------------------------------------------------------------- */

static void test_empty_file(void)
{
    printf("\n[4] Empty file (zero-length plaintext)\n");

    uint8_t pub[PQCRYPT_KEM_PUBLIC_KEY_LEN];
    uint8_t priv[PQCRYPT_KEM_PRIVATE_KEY_LEN];
    uint8_t salt[PQCRYPT_SALT_LEN];
    uint8_t wrapped[PQCRYPT_WRAPPED_KEY_LEN];
    pqcrypt_keyctx_t *ctx = NULL;

    pqcrypt_keygen(pub, priv);
    pqcrypt_rand_bytes(salt, PQCRYPT_SALT_LEN);
    pqcrypt_wrap_private_key(priv, "emptytest", salt, wrapped);
    pqcrypt_unwrap_private_key(wrapped, "emptytest", salt, &ctx);

    uint8_t kem_ct[PQCRYPT_KEM_CIPHERTEXT_LEN];
    uint8_t iv[PQCRYPT_AES_IV_LEN];
    uint8_t tag[PQCRYPT_AES_TAG_LEN];
    /* ciphertext and plaintext buffers are zero-length — use NULL */

    pqcrypt_err_t err = pqcrypt_file_encrypt(pub, (const uint8_t *)"", 0,
                                              kem_ct, iv,
                                              (uint8_t *)"", tag);
    ASSERT_EQ(err, PQCRYPT_OK, "encrypt empty file returns OK");

    err = pqcrypt_file_decrypt(ctx, kem_ct, iv,
                                (const uint8_t *)"", 0,
                                tag, (uint8_t *)"");
    ASSERT_EQ(err, PQCRYPT_OK, "decrypt empty file returns OK");

    pqcrypt_keyctx_destroy(ctx);
    pqcrypt_mem_zero(priv, sizeof(priv));
}

/* -----------------------------------------------------------------------
 * Test 5: Two encryptions of the same plaintext produce different output
 *
 * Because ML-KEM encaps uses fresh randomness each call, and because we
 * generate a fresh IV each call, encrypting the same plaintext twice must
 * produce different ciphertexts.
 * --------------------------------------------------------------------- */

static void test_encrypt_non_deterministic(void)
{
    printf("\n[5] Encryption non-determinism\n");

    uint8_t pub[PQCRYPT_KEM_PUBLIC_KEY_LEN];
    uint8_t priv[PQCRYPT_KEM_PRIVATE_KEY_LEN];
    pqcrypt_keygen(pub, priv);

    const char *msg = "same plaintext";
    size_t len = strlen(msg);

    uint8_t kem_ct1[PQCRYPT_KEM_CIPHERTEXT_LEN];
    uint8_t iv1[PQCRYPT_AES_IV_LEN];
    uint8_t *ct1 = malloc(len);
    uint8_t tag1[PQCRYPT_AES_TAG_LEN];

    uint8_t kem_ct2[PQCRYPT_KEM_CIPHERTEXT_LEN];
    uint8_t iv2[PQCRYPT_AES_IV_LEN];
    uint8_t *ct2 = malloc(len);
    uint8_t tag2[PQCRYPT_AES_TAG_LEN];

    pqcrypt_file_encrypt(pub, (const uint8_t *)msg, len,
                          kem_ct1, iv1, ct1, tag1);
    pqcrypt_file_encrypt(pub, (const uint8_t *)msg, len,
                          kem_ct2, iv2, ct2, tag2);

    ASSERT(memcmp(kem_ct1, kem_ct2, PQCRYPT_KEM_CIPHERTEXT_LEN) != 0,
           "two encryptions produce different KEM ciphertexts");
    ASSERT(memcmp(iv1, iv2, PQCRYPT_AES_IV_LEN) != 0,
           "two encryptions produce different IVs");
    ASSERT(memcmp(ct1, ct2, len) != 0,
           "two encryptions produce different ciphertexts");

    free(ct1);
    free(ct2);
    pqcrypt_mem_zero(priv, sizeof(priv));
}

/* -----------------------------------------------------------------------
 * Test 6: Random bytes utility
 * --------------------------------------------------------------------- */

static void test_rand_bytes(void)
{
    printf("\n[6] Random bytes\n");

    uint8_t buf1[32] = {0};
    uint8_t buf2[32] = {0};

    pqcrypt_err_t err = pqcrypt_rand_bytes(buf1, 32);
    ASSERT_EQ(err, PQCRYPT_OK, "rand_bytes returns OK");

    err = pqcrypt_rand_bytes(buf2, 32);
    ASSERT_EQ(err, PQCRYPT_OK, "second rand_bytes returns OK");

    ASSERT(memcmp(buf1, buf2, 32) != 0,
           "two rand_bytes calls produce different output");

    err = pqcrypt_rand_bytes(NULL, 32);
    ASSERT_EQ(err, PQCRYPT_ERR_PARAM, "NULL buffer returns PARAM error");
}

/* -----------------------------------------------------------------------
 * main
 * --------------------------------------------------------------------- */

int main(void)
{
    printf("pqcrypt-fs crypto test suite\n");
    printf("============================\n");

    pqcrypt_err_t err = pqcrypt_init();
    if (err != PQCRYPT_OK) {
        fprintf(stderr, "FATAL: pqcrypt_init failed: %s\n",
                pqcrypt_strerror(err));
        return 1;
    }

    test_keygen();
    test_key_wrapping();
    test_file_encrypt_decrypt();
    test_empty_file();
    test_encrypt_non_deterministic();
    test_rand_bytes();

    pqcrypt_cleanup();

    printf("\n============================\n");
    if (g_failures == 0) {
        printf("All tests PASSED.\n");
        return 0;
    } else {
        fprintf(stderr, "%d test(s) FAILED.\n", g_failures);
        return 1;
    }
}
