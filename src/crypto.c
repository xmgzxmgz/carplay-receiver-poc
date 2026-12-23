#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

static void hexdump(const char *label, const uint8_t *p, size_t n) {
    printf("%s", label);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int crypto_identity_generate(airplay_identity *id) {
    memset(id, 0, sizeof(*id));
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!ctx) return -1;
    EVP_PKEY *pkey = NULL;
    int ok = EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &pkey) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) return -1;
    size_t publen = sizeof(id->pub), privlen = sizeof(id->priv);
    ok = EVP_PKEY_get_raw_public_key(pkey, id->pub, &publen) == 1 &&
         EVP_PKEY_get_raw_private_key(pkey, id->priv, &privlen) == 1;
    EVP_PKEY_free(pkey);
    id->has_key = ok ? 1 : 0;
    return ok ? 0 : -1;
}

int crypto_identity_save(const airplay_identity *id, const char *path) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t n = fwrite(id->priv, 1, IDENTITY_PRIV_LEN, f) + fwrite(id->pub, 1, IDENTITY_PUB_LEN, f);
    fclose(f);
    return n == IDENTITY_PRIV_LEN + IDENTITY_PUB_LEN ? 0 : -1;
}

int crypto_identity_load(airplay_identity *id, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t buf[IDENTITY_PRIV_LEN + IDENTITY_PUB_LEN];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n != sizeof(buf)) return -1;
    memcpy(id->priv, buf, IDENTITY_PRIV_LEN);
    memcpy(id->pub, buf + IDENTITY_PRIV_LEN, IDENTITY_PUB_LEN);
    id->has_key = 1;
    return 0;
}

static EVP_PKEY *ed25519_priv_key(const airplay_identity *id) {
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, id->priv, IDENTITY_PRIV_LEN);
}

int crypto_ed25519_sign(const airplay_identity *id, const uint8_t *msg, size_t len, uint8_t sig[64]) {
    if (!id->has_key) return -1;
    EVP_PKEY *pkey = ed25519_priv_key(id);
    if (!pkey) return -1;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    size_t siglen = 64;
    int ok = mctx && EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
             EVP_DigestSign(mctx, sig, &siglen, msg, len) == 1 && siglen == 64;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int crypto_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t len, const uint8_t sig[64]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    if (!pkey) return -1;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = mctx && EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
             EVP_DigestVerify(mctx, sig, 64, msg, len) == 1;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

static int x25519_keypair_raw(uint8_t pub[32], uint8_t priv[32]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx) return -1;
    EVP_PKEY *pkey = NULL;
    int ok = EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &pkey) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) return -1;
    size_t publen = 32, privlen = 32;
    ok = EVP_PKEY_get_raw_public_key(pkey, pub, &publen) == 1 &&
         EVP_PKEY_get_raw_private_key(pkey, priv, &privlen) == 1;
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int crypto_x25519_keypair(uint8_t pub[32], uint8_t priv[32]) { return x25519_keypair_raw(pub, priv); }

int crypto_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t shared[32]) {
    EVP_PKEY *self = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32);
    if (!self || !peer) {
        EVP_PKEY_free(self);
        EVP_PKEY_free(peer);
        return -1;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(self, NULL);
    size_t outlen = 32;
    int ok = ctx && EVP_PKEY_derive_init(ctx) == 1 &&
             EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
             EVP_PKEY_derive(ctx, shared, &outlen) == 1 && outlen == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(self);
    EVP_PKEY_free(peer);
    return ok ? 0 : -1;
}

int crypto_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t tag[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, outlen = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1;
    if (ok && aad_len) ok = EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1;
    if (ok) ok = EVP_EncryptUpdate(ctx, ct, &len, pt, (int)pt_len) == 1;
    if (ok) {
        outlen = len;
        ok = EVP_EncryptFinal_ex(ctx, ct + outlen, &len) == 1;
        outlen += len;
    }
    if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok && (size_t)outlen == pt_len ? 0 : -1;
}

int crypto_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t ct_len, const uint8_t tag[16], uint8_t *pt) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, outlen = 0;
    int ok = EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1;
    if (ok && aad_len) ok = EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1;
    if (ok) ok = EVP_DecryptUpdate(ctx, pt, &len, ct, (int)ct_len) == 1;
    if (ok) {
        outlen = len;
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) == 1;
    }
    if (ok) {
        ok = EVP_DecryptFinal_ex(ctx, pt + outlen, &len) == 1;
        outlen += len;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok && (size_t)outlen == ct_len ? 0 : -1;
}

int crypto_p256_keypair(uint8_t pub_uncompressed[65], uint8_t priv[32]) {
    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    if (!pkey) return -1;
    BIGNUM *bn = NULL;
    int ok = EVP_PKEY_get_bn_param(pkey, "priv", &bn) == 1 &&
             BN_bn2binpad(bn, priv, 32) == 32;
    if (bn) BN_free(bn);
    size_t publen = 65;
    if (ok) ok = EVP_PKEY_get_octet_string_param(pkey, "pub", pub_uncompressed, 65, &publen) == 1 && publen == 65;
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int crypto_p256_sign_digest(const uint8_t priv[32], const uint8_t digest[32], uint8_t *sig_der, size_t *sig_len) {
    BIGNUM *bn = BN_bin2bn(priv, 32, NULL);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    int ok = 0;
    if (bn && pctx && EVP_PKEY_fromdata_init(pctx) == 1) {
        OSSL_PARAM params[4];
        char group[] = "P-256";
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
        params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, (unsigned char *)priv, 32);
        params[2] = OSSL_PARAM_construct_end();
        ok = EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1;
    }
    EVP_PKEY_CTX_free(pctx);
    if (bn) BN_free(bn);
    if (!ok || !pkey) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new(pkey, NULL);
    size_t outlen = *sig_len;
    ok = sctx && EVP_PKEY_sign_init(sctx) == 1 &&
         EVP_PKEY_sign(sctx, sig_der, &outlen, digest, 32) == 1;
    if (ok) *sig_len = outlen;
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int crypto_selftest(void) {
    int fails = 0;
    /* Ed25519 */
    airplay_identity id;
    uint8_t sig[64];
    const char *msg = "airplay-poc";
    if (crypto_identity_generate(&id) == 0 && crypto_ed25519_sign(&id, (const uint8_t *)msg, strlen(msg), sig) == 0 &&
        crypto_ed25519_verify(id.pub, (const uint8_t *)msg, strlen(msg), sig) == 0) {
        sig[0] ^= 1;
        int bad = crypto_ed25519_verify(id.pub, (const uint8_t *)msg, strlen(msg), sig);
        if (bad != 0) {
            printf("[PASS] Ed25519 sign/verify + tamper reject\n");
        } else {
            printf("[FAIL] Ed25519 accepted tampered signature\n");
            fails++;
        }
    } else {
        printf("[FAIL] Ed25519 sign/verify\n");
        fails++;
    }
    /* X25519 */
    uint8_t apub[32], apriv[32], bpub[32], bpriv[32], s1[32], s2[32];
    if (crypto_x25519_keypair(apub, apriv) == 0 && crypto_x25519_keypair(bpub, bpriv) == 0 &&
        crypto_x25519_shared(apriv, bpub, s1) == 0 && crypto_x25519_shared(bpriv, apub, s2) == 0 &&
        memcmp(s1, s2, 32) == 0) {
        printf("[PASS] X25519 ECDH shared secret match\n");
    } else {
        printf("[FAIL] X25519 ECDH\n");
        fails++;
    }
    /* ChaCha20-Poly1305 */
    uint8_t key[32], nonce[12], ct[32], pt[32], tag[16];
    memset(key, 0x11, sizeof(key));
    memset(nonce, 0x22, sizeof(nonce));
    const char *m2 = "pair-verify-control-frame";
    size_t m2len = strlen(m2);
    if (crypto_aead_seal(key, nonce, (const uint8_t *)"aad", 3, (const uint8_t *)m2, m2len, ct, tag) == 0 &&
        crypto_aead_open(key, nonce, (const uint8_t *)"aad", 3, ct, m2len, tag, pt) == 0 &&
        memcmp(pt, m2, m2len) == 0) {
        tag[0] ^= 1;
        int bad = crypto_aead_open(key, nonce, (const uint8_t *)"aad", 3, ct, m2len, tag, pt);
        if (bad != 0) {
            printf("[PASS] ChaCha20-Poly1305 seal/open + tamper reject\n");
        } else {
            printf("[FAIL] ChaCha20-Poly1305 accepted tampered tag\n");
            fails++;
        }
    } else {
        printf("[FAIL] ChaCha20-Poly1305\n");
        fails++;
    }
    /* P-256 MFi-style digest signing */
    uint8_t ppub[65], ppriv[32], digest[32], psig[128];
    size_t psiglen = sizeof(psig);
    memset(digest, 0x5A, sizeof(digest));
    if (crypto_p256_keypair(ppub, ppriv) == 0 &&
        crypto_p256_sign_digest(ppriv, digest, psig, &psiglen) == 0 && psiglen > 0) {
        printf("[PASS] P-256 ECDSA sign of 32-byte digest (%zu bytes DER)\n", psiglen);
    } else {
        printf("[FAIL] P-256 ECDSA sign\n");
        fails++;
    }
    hexdump("  identity pub: ", id.pub, 32);
    return fails;
}
