/*
 * crypto.h — pqcrypt-fs cryptographic API
 * the function documentation below was generated with Claude :)
 *
 * All cryptographic operations for pqcrypt-fs. This layer sits between
 * the FUSE callbacks and the underlying libraries (liboqs, OpenSSL).
 * fs_ops.c should only ever call functions declared here — it never
 * touches liboqs or OpenSSL directly.
 *
 * Key hierarchy:
 *
 *   password + salt
 *       │
 *       ▼ Argon2id
 *   wrapping_key (32 bytes, AES-256)
 *       │
 *       ▼ AES-256-GCM decrypt
 *   ml_kem_private_key  ◄──────────────────────────────────────────┐
 *       │                                                          │
 *       ▼ ML-KEM decaps(ciphertext)                                │ ML-KEM keypair
 *   shared_secret (32 bytes, never stored)                         │ generated once
 *       │                                                          │ at fs_init
 *       ▼ HKDF-SHA256                                              │
 *   file_aes_key (32 bytes)                                        │
 *       │                                                          │
 *       ▼ AES-256-GCM                                              │
 *   ciphertext + auth_tag + kem_ciphertext (stored per-file)───────┘
 *
 * Dependencies:
 *   liboqs  >= 0.10.0   (ML-KEM-768, OQS_KEM_*)
 *   OpenSSL >= 3.0      (AES-256-GCM, HKDF, Argon2id, RAND_bytes)
 *   libargon2           (Argon2id — used if OpenSSL < 3.2)
 */

#ifndef PQCRYPT_CRYPTO_H
#define PQCRYPT_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* -----------------------------------------------------------------------
 * Constants
 * --------------------------------------------------------------------- */

/* ML-KEM-768 sizes (FIPS 203, §6) */
#define PQCRYPT_KEM_PUBLIC_KEY_LEN   1184   /* ML-KEM-768 encapsulation key   */
#define PQCRYPT_KEM_PRIVATE_KEY_LEN  2400   /* ML-KEM-768 decapsulation key   */
#define PQCRYPT_KEM_CIPHERTEXT_LEN   1088   /* ML-KEM-768 ciphertext per file */
#define PQCRYPT_KEM_SHARED_SECRET_LEN  32   /* shared secret output           */

/* AES-256-GCM sizes */
#define PQCRYPT_AES_KEY_LEN    32   /* 256-bit key                    */
#define PQCRYPT_AES_IV_LEN     12   /* 96-bit IV (GCM recommended)    */
#define PQCRYPT_AES_TAG_LEN    16   /* 128-bit authentication tag     */

/* Key derivation */
#define PQCRYPT_SALT_LEN       32   /* Argon2id salt                  */
#define PQCRYPT_HKDF_INFO_LEN  16   /* HKDF context string length     */

/* Argon2id parameters — tuned for interactive login (~0.5s on modern hw).
 * Increase ARGON2_TIME and ARGON2_MEMORY for higher-security deployments. */
#define PQCRYPT_ARGON2_TIME      3          /* iterations              */
#define PQCRYPT_ARGON2_MEMORY    (64*1024)  /* 64 MiB                  */
#define PQCRYPT_ARGON2_THREADS   1          /* keep single-threaded    */

/* -----------------------------------------------------------------------
 * Error codes
 * --------------------------------------------------------------------- */

typedef enum {
    PQCRYPT_OK            =  0,
    PQCRYPT_ERR_OOM       = -1,   /* memory allocation failure         */
    PQCRYPT_ERR_KEM       = -2,   /* liboqs ML-KEM operation failed    */
    PQCRYPT_ERR_AES       = -3,   /* OpenSSL AES-GCM failure           */
    PQCRYPT_ERR_HKDF      = -4,   /* HKDF derivation failed            */
    PQCRYPT_ERR_ARGON2    = -5,   /* Argon2id derivation failed        */
    PQCRYPT_ERR_AUTH      = -6,   /* GCM tag verification failed       */
    PQCRYPT_ERR_RAND      = -7,   /* RNG failure                       */
    PQCRYPT_ERR_PARAM     = -8,   /* invalid parameter / NULL pointer  */
} pqcrypt_err_t;

/* -----------------------------------------------------------------------
 * Opaque key context
 *
 * Holds the in-memory private key after a successful mount. Allocated by
 * pqcrypt_keyctx_create(), freed and zeroed by pqcrypt_keyctx_destroy().
 * Never expose the raw private key bytes outside this module.
 * --------------------------------------------------------------------- */

typedef struct pqcrypt_keyctx pqcrypt_keyctx_t;

/* -----------------------------------------------------------------------
 * Initialisation / teardown
 * --------------------------------------------------------------------- */

/*
 * pqcrypt_init()
 *
 * Must be called once before any other function. Initialises OpenSSL and
 * verifies that liboqs was compiled with ML-KEM-768 support.
 *
 * Returns PQCRYPT_OK or PQCRYPT_ERR_KEM if ML-KEM-768 is unavailable.
 */
pqcrypt_err_t pqcrypt_init(void);

/*
 * pqcrypt_cleanup()
 *
 * Releases global library state. Call once on shutdown.
 */
void pqcrypt_cleanup(void);

/* -----------------------------------------------------------------------
 * Key generation (run once at filesystem creation)
 * --------------------------------------------------------------------- */

/*
 * pqcrypt_keygen()
 *
 * Generates a fresh ML-KEM-768 keypair.
 *
 * Outputs:
 *   public_key   — PQCRYPT_KEM_PUBLIC_KEY_LEN bytes, caller-allocated
 *   private_key  — PQCRYPT_KEM_PRIVATE_KEY_LEN bytes, caller-allocated
 *
 * The private key must be protected immediately after this call (see
 * pqcrypt_wrap_private_key). Zeroise it when no longer needed.
 */
pqcrypt_err_t pqcrypt_keygen(
    uint8_t *public_key,   /* out: PQCRYPT_KEM_PUBLIC_KEY_LEN  bytes */
    uint8_t *private_key   /* out: PQCRYPT_KEM_PRIVATE_KEY_LEN bytes */
);

/* -----------------------------------------------------------------------
 * Key wrapping (protecting the private key at rest)
 * --------------------------------------------------------------------- */

/*
 * pqcrypt_wrap_private_key()
 *
 * Derives a wrapping key from (password, salt) using Argon2id, then
 * encrypts the ML-KEM private key with AES-256-GCM.
 *
 * The salt must be randomly generated by the caller (PQCRYPT_SALT_LEN
 * bytes from pqcrypt_rand_bytes). It is stored in the filesystem header
 * alongside the wrapped key — it is NOT secret.
 *
 * Outputs:
 *   wrapped_out  — caller-allocated buffer of size:
 *                  PQCRYPT_AES_IV_LEN + PQCRYPT_KEM_PRIVATE_KEY_LEN
 *                  + PQCRYPT_AES_TAG_LEN
 *                  = 12 + 2400 + 16 = 2428 bytes
 */
pqcrypt_err_t pqcrypt_wrap_private_key(
    const uint8_t *private_key,    /* in:  PQCRYPT_KEM_PRIVATE_KEY_LEN bytes */
    const char    *password,       /* in:  null-terminated passphrase        */
    const uint8_t *salt,           /* in:  PQCRYPT_SALT_LEN bytes            */
    uint8_t       *wrapped_out     /* out: IV + ciphertext + tag (2428 B)    */
);

/* Byte length of the wrapped private key blob */
#define PQCRYPT_WRAPPED_KEY_LEN \
    (PQCRYPT_AES_IV_LEN + PQCRYPT_KEM_PRIVATE_KEY_LEN + PQCRYPT_AES_TAG_LEN)

/*
 * pqcrypt_unwrap_private_key()
 *
 * Derives the wrapping key from (password, salt), then decrypts and
 * authenticates the wrapped private key blob.
 *
 * Returns PQCRYPT_ERR_AUTH if the password is wrong or the blob is
 * corrupt — callers should treat this as "bad password" to the user.
 *
 * On success allocates and returns a pqcrypt_keyctx_t holding the
 * decrypted private key in memory. Caller must call
 * pqcrypt_keyctx_destroy() when done (e.g. on unmount).
 */
pqcrypt_err_t pqcrypt_unwrap_private_key(
    const uint8_t   *wrapped,      /* in:  PQCRYPT_WRAPPED_KEY_LEN bytes     */
    const char      *password,     /* in:  null-terminated passphrase        */
    const uint8_t   *salt,         /* in:  PQCRYPT_SALT_LEN bytes            */
    pqcrypt_keyctx_t **ctx_out     /* out: allocated key context             */
);

/*
 * pqcrypt_keyctx_check()
 *
 * Returns 1 if the private key held in ctx matches the given raw key bytes,
 * 0 otherwise. Exists solely to allow tests to verify round-trip correctness
 * without breaking the opacity of pqcrypt_keyctx_t.
 */
int pqcrypt_keyctx_check(
    const pqcrypt_keyctx_t *ctx,
    const uint8_t          *private_key   /* PQCRYPT_KEM_PRIVATE_KEY_LEN bytes */
);

/*
 * pqcrypt_keyctx_destroy()
 *
 * Zeroes and frees the key context. Safe to call with NULL.
 */
void pqcrypt_keyctx_destroy(pqcrypt_keyctx_t *ctx);

/* -----------------------------------------------------------------------
 * File encryption / decryption
 * --------------------------------------------------------------------- */

/*
 * pqcrypt_file_encrypt()
 *
 * Encrypts plaintext for storage. For each call:
 *   1. ML-KEM encaps(public_key) → (kem_ct, shared_secret)
 *   2. HKDF-SHA256(shared_secret) → file_aes_key
 *   3. AES-256-GCM(file_aes_key, iv, plaintext) → ciphertext + tag
 *
 * The KEM ciphertext, IV, and GCM tag must be stored alongside the
 * encrypted data (see fileformat.h for the on-disk layout).
 *
 * Inputs:
 *   public_key   — PQCRYPT_KEM_PUBLIC_KEY_LEN bytes
 *   plaintext    — arbitrary length
 *   plaintext_len
 *
 * Outputs (all caller-allocated):
 *   kem_ct       — PQCRYPT_KEM_CIPHERTEXT_LEN bytes
 *   iv           — PQCRYPT_AES_IV_LEN bytes
 *   ciphertext   — plaintext_len bytes (GCM is a stream cipher — same length)
 *   tag          — PQCRYPT_AES_TAG_LEN bytes
 */
pqcrypt_err_t pqcrypt_file_encrypt(
    const uint8_t *public_key,     /* in:  PQCRYPT_KEM_PUBLIC_KEY_LEN bytes  */
    const uint8_t *plaintext,      /* in:  data to encrypt                   */
    size_t         plaintext_len,  /* in:  length of plaintext               */
    uint8_t       *kem_ct,         /* out: PQCRYPT_KEM_CIPHERTEXT_LEN bytes  */
    uint8_t       *iv,             /* out: PQCRYPT_AES_IV_LEN bytes          */
    uint8_t       *ciphertext,     /* out: plaintext_len bytes               */
    uint8_t       *tag             /* out: PQCRYPT_AES_TAG_LEN bytes         */
);

/*
 * pqcrypt_file_decrypt()
 *
 * Decrypts a file encrypted by pqcrypt_file_encrypt(). For each call:
 *   1. ML-KEM decaps(ctx->private_key, kem_ct) → shared_secret
 *   2. HKDF-SHA256(shared_secret) → file_aes_key
 *   3. AES-256-GCM-Decrypt(file_aes_key, iv, ciphertext, tag) → plaintext
 *
 * Returns PQCRYPT_ERR_AUTH if the GCM tag fails — indicates corruption
 * or tampering.
 *
 * plaintext must be caller-allocated to ciphertext_len bytes.
 */
pqcrypt_err_t pqcrypt_file_decrypt(
    const pqcrypt_keyctx_t *ctx,   /* in:  key context from unwrap           */
    const uint8_t *kem_ct,         /* in:  PQCRYPT_KEM_CIPHERTEXT_LEN bytes  */
    const uint8_t *iv,             /* in:  PQCRYPT_AES_IV_LEN bytes          */
    const uint8_t *ciphertext,     /* in:  encrypted data                    */
    size_t         ciphertext_len, /* in:  length of ciphertext              */
    const uint8_t *tag,            /* in:  PQCRYPT_AES_TAG_LEN bytes         */
    uint8_t       *plaintext       /* out: ciphertext_len bytes              */
);

/* -----------------------------------------------------------------------
 * Utilities
 * --------------------------------------------------------------------- */

/*
 * pqcrypt_rand_bytes()
 *
 * Fills buf with len cryptographically secure random bytes.
 * Thin wrapper around RAND_bytes() with explicit error checking.
 */
pqcrypt_err_t pqcrypt_rand_bytes(uint8_t *buf, size_t len);

/*
 * pqcrypt_mem_zero()
 *
 * Securely zeroes len bytes at ptr. Guaranteed not to be optimised away
 * by the compiler (uses OPENSSL_cleanse internally).
 */
void pqcrypt_mem_zero(void *ptr, size_t len);

/*
 * pqcrypt_strerror()
 *
 * Returns a human-readable string for a pqcrypt_err_t value.
 */
const char *pqcrypt_strerror(pqcrypt_err_t err);

#endif /* PQCRYPT_CRYPTO_H */
