#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define IDENTITY_PUB_LEN 32
#define IDENTITY_PRIV_LEN 32

typedef struct {
    uint8_t pub[IDENTITY_PUB_LEN];
    uint8_t priv[IDENTITY_PRIV_LEN];
    int has_key; /* Ed25519 identity loaded */
} airplay_identity;

/* Generate a fresh Ed25519 identity (persisted by caller if desired). */
int crypto_identity_generate(airplay_identity *id);
int crypto_identity_save(const airplay_identity *id, const char *path);
int crypto_identity_load(airplay_identity *id, const char *path);

/* Ed25519 sign/verify (used by PairVerify accessory signature). */
int crypto_ed25519_sign(const airplay_identity *id, const uint8_t *msg, size_t len, uint8_t sig[64]);
int crypto_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t len, const uint8_t sig[64]);

/* X25519 ephemeral key agreement (PairVerify). */
int crypto_x25519_keypair(uint8_t pub[32], uint8_t priv[32]);
int crypto_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t shared[32]);

/* ChaCha20-Poly1305 AEAD (encrypted RTSP control channel). */
int crypto_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t tag[16]);
int crypto_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t ct_len, const uint8_t tag[16], uint8_t *pt);

/* MFi / iAP2 accessory auth: ECDSA P-256 (NONEwithECDSA) over a 32-byte digest. */
int crypto_p256_keypair(uint8_t pub_uncompressed[65], uint8_t priv[32]);
int crypto_p256_sign_digest(const uint8_t priv[32], const uint8_t digest[32], uint8_t *sig_der, size_t *sig_len);

/* Self-test of every primitive; prints PASS/FAIL lines. Returns 0 if all pass. */
int crypto_selftest(void);

#endif
