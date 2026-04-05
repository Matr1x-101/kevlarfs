/*
 * crypto.c — pqcrypt-fs cryptographic implementation
 * the function documentation below was generated with Claude :)
 *
 * Implements the API declared in crypto.h. All cryptographic operations
 * are isolated here; the FUSE layer never touches liboqs or OpenSSL
 * directly.
 *
 * Library versions required:
 *   liboqs  >= 0.10.0  (provides OQS_KEM_ml_kem_768_*)
 *   OpenSSL >= 3.0     (EVP_aead, EVP_KDF for HKDF, RAND_bytes)
 *
 */

#include "crypto.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* liboqs */
#include <oqs/oqs.h>

/* OpenSSL */
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>   /* OPENSSL_cleanse */
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

/* Argon2 (libargon2) */
#include <argon2.h>

/* -----------------------------------------------------------------------
 * Internal helpers — forward declarations
 * --------------------------------------------------------------------- */

static pqcrypt_err_t derive_wrapping_key(
    const char    *password,
    const uint8_t *salt,
    uint8_t       *key_out    /* PQCRYPT_AES_KEY_LEN bytes */
);

static pqcrypt_err_t aes_256_gcm_encrypt(
    const uint8_t *key,          /* 32 bytes */
    const uint8_t *iv,           /* 12 bytes */
    const uint8_t *plaintext,
    size_t         plaintext_len,
    uint8_t       *ciphertext,   /* plaintext_len bytes out */
    uint8_t       *tag           /* 16 bytes out */
);

static pqcrypt_err_t aes_256_gcm_decrypt(
    const uint8_t *key,
    const uint8_t *iv,
    const uint8_t *ciphertext,
    size_t         ciphertext_len,
    const uint8_t *tag,
    uint8_t       *plaintext
);

static pqcrypt_err_t hkdf_derive_file_key(
    const uint8_t *shared_secret,   /* PQCRYPT_KEM_SHARED_SECRET_LEN bytes */
    uint8_t       *key_out          /* PQCRYPT_AES_KEY_LEN bytes           */
);

/* -----------------------------------------------------------------------
 * Opaque key context definition
 * --------------------------------------------------------------------- */

struct pqcrypt_keyctx {
    uint8_t private_key[PQCRYPT_KEM_PRIVATE_KEY_LEN];
};

/* -----------------------------------------------------------------------
 * Initialisation / teardown
 * --------------------------------------------------------------------- */

pqcrypt_err_t pqcrypt_init(void)
{
    /* Verify ML-KEM-768 is available in this liboqs build */
    if (!OQS_KEM_alg_is_enabled(OQS_KEM_alg_ml_kem_768)) {
        fprintf(stderr, "pqcrypt: ML-KEM-768 not available in this liboqs build\n");
        return PQCRYPT_ERR_KEM;
    }

    return PQCRYPT_OK;
}

void pqcrypt_cleanup(void)
{
    OQS_destroy();
}

/* -----------------------------------------------------------------------
 * Key generation
 * --------------------------------------------------------------------- */

pqcrypt_err_t pqcrypt_keygen(
    uint8_t *public_key,
    uint8_t *private_key)
{
    if (!public_key || !private_key)
        return PQCRYPT_ERR_PARAM;

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem)
        return PQCRYPT_ERR_KEM;

    OQS_STATUS rc = OQS_KEM_keypair(kem, public_key, private_key);
    OQS_KEM_free(kem);

    return (rc == OQS_SUCCESS) ? PQCRYPT_OK : PQCRYPT_ERR_KEM;
}

/* -----------------------------------------------------------------------
 * Key wrapping — protect the private key at rest
 * --------------------------------------------------------------------- */

pqcrypt_err_t pqcrypt_wrap_private_key(
    const uint8_t *private_key,
    const char    *password,
    const uint8_t *salt,
    uint8_t       *wrapped_out)
{
    if (!private_key || !password || !salt || !wrapped_out)
        return PQCRYPT_ERR_PARAM;

    pqcrypt_err_t err;
    uint8_t wrapping_key[PQCRYPT_AES_KEY_LEN];
    uint8_t iv[PQCRYPT_AES_IV_LEN];

    /* 1. Derive wrapping key from password + salt via Argon2id */
    err = derive_wrapping_key(password, salt, wrapping_key);
    if (err != PQCRYPT_OK)
        goto cleanup;

    /* 2. Generate random IV for this wrapping operation */
    err = pqcrypt_rand_bytes(iv, PQCRYPT_AES_IV_LEN);
    if (err != PQCRYPT_OK)
        goto cleanup;

    /*
     * 3. Encrypt: layout of wrapped_out is:
     *    [ IV (12) | ciphertext (2400) | tag (16) ]
     */
    uint8_t *ct_ptr  = wrapped_out + PQCRYPT_AES_IV_LEN;
    uint8_t *tag_ptr = ct_ptr + PQCRYPT_KEM_PRIVATE_KEY_LEN;

    memcpy(wrapped_out, iv, PQCRYPT_AES_IV_LEN);

    err = aes_256_gcm_encrypt(
        wrapping_key,
        iv,
        private_key, PQCRYPT_KEM_PRIVATE_KEY_LEN,
        ct_ptr,
        tag_ptr
    );

cleanup:
    pqcrypt_mem_zero(wrapping_key, sizeof(wrapping_key));
    pqcrypt_mem_zero(iv, sizeof(iv));
    return err;
}

pqcrypt_err_t pqcrypt_unwrap_private_key(
    const uint8_t    *wrapped,
    const char       *password,
    const uint8_t    *salt,
    pqcrypt_keyctx_t **ctx_out)
{
    if (!wrapped || !password || !salt || !ctx_out)
        return PQCRYPT_ERR_PARAM;

    pqcrypt_err_t err;
    uint8_t wrapping_key[PQCRYPT_AES_KEY_LEN];

    /* Parse the wrapped blob layout: IV | ciphertext | tag */
    const uint8_t *iv      = wrapped;
    const uint8_t *ct      = wrapped + PQCRYPT_AES_IV_LEN;
    const uint8_t *tag     = ct + PQCRYPT_KEM_PRIVATE_KEY_LEN;

    /* 1. Derive same wrapping key */
    err = derive_wrapping_key(password, salt, wrapping_key);
    if (err != PQCRYPT_OK)
        goto cleanup_key;

    /* 2. Allocate key context */
    pqcrypt_keyctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        err = PQCRYPT_ERR_OOM;
        goto cleanup_key;
    }

    /* 3. Decrypt and authenticate — PQCRYPT_ERR_AUTH if tag fails */
    err = aes_256_gcm_decrypt(
        wrapping_key,
        iv,
        ct, PQCRYPT_KEM_PRIVATE_KEY_LEN,
        tag,
        ctx->private_key
    );

    if (err != PQCRYPT_OK) {
        pqcrypt_mem_zero(ctx, sizeof(*ctx));
        free(ctx);
        goto cleanup_key;
    }

    *ctx_out = ctx;

cleanup_key:
    pqcrypt_mem_zero(wrapping_key, sizeof(wrapping_key));
    return err;
}

int pqcrypt_keyctx_check(
    const pqcrypt_keyctx_t *ctx,
    const uint8_t          *private_key)
{
    if (!ctx || !private_key)
        return 0;
    return memcmp(ctx->private_key, private_key,
                  PQCRYPT_KEM_PRIVATE_KEY_LEN) == 0;
}

void pqcrypt_keyctx_destroy(pqcrypt_keyctx_t *ctx)
{
    if (!ctx)
        return;
    pqcrypt_mem_zero(ctx, sizeof(*ctx));
    free(ctx);
}

/* -----------------------------------------------------------------------
 * File encryption
 * --------------------------------------------------------------------- */

pqcrypt_err_t pqcrypt_file_encrypt(
    const uint8_t *public_key,
    const uint8_t *plaintext,
    size_t         plaintext_len,
    uint8_t       *kem_ct,
    uint8_t       *iv,
    uint8_t       *ciphertext,
    uint8_t       *tag)
{
    if (!public_key || !plaintext || !kem_ct || !iv || !ciphertext || !tag)
        return PQCRYPT_ERR_PARAM;

    pqcrypt_err_t err;
    uint8_t shared_secret[PQCRYPT_KEM_SHARED_SECRET_LEN];
    uint8_t file_key[PQCRYPT_AES_KEY_LEN];

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        err = PQCRYPT_ERR_KEM;
        goto cleanup;
    }

    /* 1. ML-KEM encaps: public_key → (kem_ct, shared_secret) */
    OQS_STATUS rc = OQS_KEM_encaps(kem, kem_ct, shared_secret, public_key);
    OQS_KEM_free(kem);
    kem = NULL;

    if (rc != OQS_SUCCESS) {
        err = PQCRYPT_ERR_KEM;
        goto cleanup;
    }

    /* 2. Derive per-file AES key from shared secret via HKDF */
    err = hkdf_derive_file_key(shared_secret, file_key);
    if (err != PQCRYPT_OK)
        goto cleanup;

    /* 3. Generate fresh IV for this file */
    err = pqcrypt_rand_bytes(iv, PQCRYPT_AES_IV_LEN);
    if (err != PQCRYPT_OK)
        goto cleanup;

    /* 4. AES-256-GCM encrypt */
    err = aes_256_gcm_encrypt(file_key, iv, plaintext, plaintext_len,
                               ciphertext, tag);

cleanup:
    pqcrypt_mem_zero(shared_secret, sizeof(shared_secret));
    pqcrypt_mem_zero(file_key, sizeof(file_key));
    if (kem) OQS_KEM_free(kem);
    return err;
}

/* -----------------------------------------------------------------------
 * File decryption
 * --------------------------------------------------------------------- */

pqcrypt_err_t pqcrypt_file_decrypt(
    const pqcrypt_keyctx_t *ctx,
    const uint8_t *kem_ct,
    const uint8_t *iv,
    const uint8_t *ciphertext,
    size_t         ciphertext_len,
    const uint8_t *tag,
    uint8_t       *plaintext)
{
    if (!ctx || !kem_ct || !iv || !ciphertext || !tag || !plaintext)
        return PQCRYPT_ERR_PARAM;

    pqcrypt_err_t err;
    uint8_t shared_secret[PQCRYPT_KEM_SHARED_SECRET_LEN];
    uint8_t file_key[PQCRYPT_AES_KEY_LEN];

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        err = PQCRYPT_ERR_KEM;
        goto cleanup;
    }

    /* 1. ML-KEM decaps: (private_key, kem_ct) → shared_secret */
    OQS_STATUS rc = OQS_KEM_decaps(kem, shared_secret, kem_ct,
                                    ctx->private_key);
    OQS_KEM_free(kem);
    kem = NULL;

    if (rc != OQS_SUCCESS) {
        err = PQCRYPT_ERR_KEM;
        goto cleanup;
    }

    /* 2. Re-derive the same per-file AES key */
    err = hkdf_derive_file_key(shared_secret, file_key);
    if (err != PQCRYPT_OK)
        goto cleanup;

    /* 3. AES-256-GCM decrypt + verify tag */
    err = aes_256_gcm_decrypt(file_key, iv, ciphertext, ciphertext_len,
                               tag, plaintext);

cleanup:
    pqcrypt_mem_zero(shared_secret, sizeof(shared_secret));
    pqcrypt_mem_zero(file_key, sizeof(file_key));
    if (kem) OQS_KEM_free(kem);
    return err;
}

/* -----------------------------------------------------------------------
 * Utilities
 * --------------------------------------------------------------------- */

pqcrypt_err_t pqcrypt_rand_bytes(uint8_t *buf, size_t len)
{
    if (!buf || len == 0)
        return PQCRYPT_ERR_PARAM;

    if (RAND_bytes(buf, (int)len) != 1)
        return PQCRYPT_ERR_RAND;

    return PQCRYPT_OK;
}

void pqcrypt_mem_zero(void *ptr, size_t len)
{
    if (ptr && len > 0)
        OPENSSL_cleanse(ptr, len);
}

const char *pqcrypt_strerror(pqcrypt_err_t err)
{
    switch (err) {
        case PQCRYPT_OK:         return "success";
        case PQCRYPT_ERR_OOM:    return "out of memory";
        case PQCRYPT_ERR_KEM:    return "ML-KEM operation failed";
        case PQCRYPT_ERR_AES:    return "AES-256-GCM operation failed";
        case PQCRYPT_ERR_HKDF:   return "HKDF key derivation failed";
        case PQCRYPT_ERR_ARGON2: return "Argon2id key derivation failed";
        case PQCRYPT_ERR_AUTH:   return "authentication tag verification failed (wrong password or corrupt data)";
        case PQCRYPT_ERR_RAND:   return "random number generation failed";
        case PQCRYPT_ERR_PARAM:  return "invalid parameter (NULL pointer or bad size)";
        default:                 return "unknown error";
    }
}

/* -----------------------------------------------------------------------
 * Internal: Argon2id password-based key derivation
 *
 * Derives a 256-bit wrapping key from a user password and random salt.
 * Uses libargon2 directly for portability across OpenSSL versions.
 *
 * Parameters are set conservatively for interactive use (~0.5s).
 * For a deployment where mount time is not interactive, increase
 * PQCRYPT_ARGON2_TIME to 10 and PQCRYPT_ARGON2_MEMORY to 256*1024.
 * --------------------------------------------------------------------- */

static pqcrypt_err_t derive_wrapping_key(
    const char    *password,
    const uint8_t *salt,
    uint8_t       *key_out)
{
    int rc = argon2id_hash_raw(
        PQCRYPT_ARGON2_TIME,
        PQCRYPT_ARGON2_MEMORY,
        PQCRYPT_ARGON2_THREADS,
        password, strlen(password),
        salt,     PQCRYPT_SALT_LEN,
        key_out,  PQCRYPT_AES_KEY_LEN
    );

    return (rc == ARGON2_OK) ? PQCRYPT_OK : PQCRYPT_ERR_ARGON2;
}

/* -----------------------------------------------------------------------
 * Internal: AES-256-GCM encrypt
 *
 * Standard OpenSSL EVP AEAD interface. GCM produces a ciphertext of
 * exactly plaintext_len bytes (stream cipher mode) plus a 16-byte tag.
 *
 * We do not use Additional Authenticated Data (AAD) here. If you want
 * to authenticate the file path or inode number alongside the content,
 * add it as AAD via EVP_EncryptUpdate with no output buffer — a natural
 * future extension.
 * --------------------------------------------------------------------- */

static pqcrypt_err_t aes_256_gcm_encrypt(
    const uint8_t *key,
    const uint8_t *iv,
    const uint8_t *plaintext,
    size_t         plaintext_len,
    uint8_t       *ciphertext,
    uint8_t       *tag)
{
    pqcrypt_err_t result = PQCRYPT_ERR_AES;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return PQCRYPT_ERR_OOM;

    int len = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;

    /* Set IV length explicitly (12 bytes — GCM recommended) */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                             PQCRYPT_AES_IV_LEN, NULL) != 1)
        goto done;

    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1)
        goto done;

    /* Encrypt plaintext. For zero-length files this is a no-op but still
     * valid — GCM will produce a tag over the empty message. */
    if (plaintext_len > 0) {
        if (EVP_EncryptUpdate(ctx, ciphertext, &len,
                              plaintext, (int)plaintext_len) != 1)
            goto done;
    }

    /* Finalise (no output for GCM — all ciphertext already written) */
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1)
        goto done;

    /* Extract 16-byte authentication tag */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                             PQCRYPT_AES_TAG_LEN, tag) != 1)
        goto done;

    result = PQCRYPT_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

/* -----------------------------------------------------------------------
 * Internal: AES-256-GCM decrypt
 *
 * Returns PQCRYPT_ERR_AUTH if the tag does not verify. The plaintext
 * buffer is zeroed on authentication failure to prevent accidental use
 * of unauthenticated data.
 * --------------------------------------------------------------------- */

static pqcrypt_err_t aes_256_gcm_decrypt(
    const uint8_t *key,
    const uint8_t *iv,
    const uint8_t *ciphertext,
    size_t         ciphertext_len,
    const uint8_t *tag,
    uint8_t       *plaintext)
{
    pqcrypt_err_t result = PQCRYPT_ERR_AES;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return PQCRYPT_ERR_OOM;

    int len = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                             PQCRYPT_AES_IV_LEN, NULL) != 1)
        goto done;

    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1)
        goto done;

    if (ciphertext_len > 0) {
        if (EVP_DecryptUpdate(ctx, plaintext, &len,
                              ciphertext, (int)ciphertext_len) != 1)
            goto done;
    }

    /* Provide the expected tag before EVP_DecryptFinal_ex */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                             PQCRYPT_AES_TAG_LEN, (void *)tag) != 1)
        goto done;

    /*
     * EVP_DecryptFinal_ex returns 1 on tag match, <=0 on mismatch.
     * This is the authentication check — if it fails we must not use
     * the plaintext.
     */
    int final_rc = EVP_DecryptFinal_ex(ctx, plaintext + len, &len);
    if (final_rc <= 0) {
        /* Zero the output buffer — do not leak unauthenticated plaintext */
        if (ciphertext_len > 0)
            pqcrypt_mem_zero(plaintext, ciphertext_len);
        result = PQCRYPT_ERR_AUTH;
        goto done;
    }

    result = PQCRYPT_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

/* -----------------------------------------------------------------------
 * Internal: HKDF-SHA256 file key derivation
 *
 * Derives a 256-bit AES key from the ML-KEM shared secret using
 * HKDF (RFC 5869) with SHA-256.
 *
 * We use a fixed info string "pqcrypt-fs file key v1" to domain-separate
 * this derivation from any other uses of the shared secret. No salt is
 * used — the shared secret is already uniformly random.
 * --------------------------------------------------------------------- */

static pqcrypt_err_t hkdf_derive_file_key(
    const uint8_t *shared_secret,
    uint8_t       *key_out)
{
    pqcrypt_err_t result = PQCRYPT_ERR_HKDF;

    /* Domain separation label — change version string if key format changes */
    static const char info[] = "pqcrypt-fs file key v1";

    EVP_KDF       *kdf = NULL;
    EVP_KDF_CTX   *kctx = NULL;

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf)
        goto done;

    kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx)
        goto done;

    OSSL_PARAM params[5];
    int i = 0;

    params[i++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, "SHA256", 0);

    params[i++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY,
        (void *)shared_secret, PQCRYPT_KEM_SHARED_SECRET_LEN);

    params[i++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO,
        (void *)info, strlen(info));

    params[i++] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, key_out, PQCRYPT_AES_KEY_LEN, params) != 1)
        goto done;

    result = PQCRYPT_OK;

done:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return result;
}
