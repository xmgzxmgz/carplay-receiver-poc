#include "mfi_identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/pkcs7.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n <= 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    uint8_t *buf = malloc((size_t)n);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    if (got != (size_t)n) {
        free(buf);
        return NULL;
    }
    *out_len = got;
    return buf;
}

static void print_hex(const char *label, const uint8_t *p, size_t n) {
    printf("%s", label);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int mfi_identity_load(mfi_identity *m, const char *p7b_path, const char *pk8_path) {
    memset(m, 0, sizeof(*m));
    if (!p7b_path || !pk8_path) return -1;

    /* --- certificate.p7b (PKCS#7 signedData, certs only) --- */
    size_t p7b_len = 0;
    uint8_t *p7b = read_file(p7b_path, &p7b_len);
    if (!p7b) {
        fprintf(stderr, "[mfi] cannot read %s\n", p7b_path);
        return -1;
    }
    const unsigned char *p = p7b;
    PKCS7 *p7 = d2i_PKCS7(NULL, &p, (long)p7b_len);
    if (!p7 || !PKCS7_type_is_signed(p7) || !p7->d.sign || !p7->d.sign->cert ||
        sk_X509_num(p7->d.sign->cert) < 1) {
        fprintf(stderr, "[mfi] %s is not a certs-only PKCS#7\n", p7b_path);
        if (p7) PKCS7_free(p7);
        free(p7b);
        return -1;
    }
    X509 *cert = sk_X509_value(p7->d.sign->cert, 0);
    if (!cert) {
        fprintf(stderr, "[mfi] no certificate inside %s\n", p7b_path);
        PKCS7_free(p7);
        free(p7b);
        return -1;
    }
    X509_up_ref(cert);
    PKCS7_free(p7); /* releases the stack's reference; we hold our own */

    /* --- identity.pk8 (PKCS#8 DER, EC P-256) --- */
    size_t pk8_len = 0;
    uint8_t *pk8 = read_file(pk8_path, &pk8_len);
    if (!pk8) {
        fprintf(stderr, "[mfi] cannot read %s\n", pk8_path);
        X509_free(cert);
        free(p7b);
        return -1;
    }
    const unsigned char *q = pk8;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &q, (long)pk8_len);
    free(pk8);
    if (!key) {
        fprintf(stderr, "[mfi] %s is not a PKCS#8 private key\n", pk8_path);
        X509_free(cert);
        free(p7b);
        return -1;
    }
    if (!EVP_PKEY_is_a(key, "EC")) {
        fprintf(stderr, "[mfi] %s is not an EC key\n", pk8_path);
        EVP_PKEY_free(key);
        X509_free(cert);
        free(p7b);
        return -1;
    }
    EVP_PKEY *cert_pub = X509_get0_pubkey(cert);
    if (!cert_pub || EVP_PKEY_eq(key, cert_pub) != 1) {
        fprintf(stderr, "[mfi] private key does NOT match certificate public key\n");
        EVP_PKEY_free(key);
        X509_free(cert);
        free(p7b);
        return -1;
    }

    m->priv = key;
    m->cert = cert;
    m->p7b = p7b;
    m->p7b_len = p7b_len;
    m->loaded = 1;
    return 0;
}

void mfi_identity_free(mfi_identity *m) {
    if (!m) return;
    EVP_PKEY_free(m->priv);
    X509_free(m->cert);
    free(m->p7b);
    memset(m, 0, sizeof(*m));
}

int mfi_identity_sign_challenge(const mfi_identity *m, const uint8_t challenge[32], uint8_t *sig_der,
                                size_t *sig_len) {
    if (!m || !m->loaded || !sig_len || *sig_len < 80) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(m->priv, NULL);
    if (!ctx) return -1;
    size_t n = *sig_len;
    int ok = EVP_PKEY_sign_init(ctx) == 1 && EVP_PKEY_sign(ctx, sig_der, &n, challenge, 32) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (ok) *sig_len = n;
    return ok ? 0 : -1;
}

int mfi_identity_verify_challenge(const mfi_identity *m, const uint8_t challenge[32], const uint8_t *sig_der,
                                  size_t sig_len) {
    if (!m || !m->loaded) return -1;
    EVP_PKEY *pub = X509_get0_pubkey(m->cert);
    if (!pub) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub, NULL);
    if (!ctx) return -1;
    int ok = EVP_PKEY_verify_init(ctx) == 1 && EVP_PKEY_verify(ctx, sig_der, sig_len, challenge, 32) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok == 1 ? 0 : -1;
}

int mfi_identity_selftest(const char *p7b_path, const char *pk8_path) {
    int fails = 0;
    mfi_identity m;
    if (mfi_identity_load(&m, p7b_path, pk8_path) != 0) {
        printf("[FAIL] MFi identity load (%s, %s)\n", p7b_path, pk8_path);
        return 1;
    }
    char subj[256] = {0};
    X509_NAME_oneline(X509_get_subject_name(m.cert), subj, sizeof(subj));
    printf("  subject : %s\n", subj);
    printf("  issuer  : ");
    X509_NAME_oneline(X509_get_issuer_name(m.cert), subj, sizeof(subj));
    printf("%s\n", subj);
    const ASN1_INTEGER *ser = X509_get0_serialNumber(m.cert);
    {
        BIGNUM *bn = ASN1_INTEGER_to_BN(ser, NULL);
        if (bn) {
            uint8_t raw[32];
            int n = BN_bn2binpad(bn, raw, 16);
            if (n > 0) print_hex("  serial  : ", raw, (size_t)n);
            BN_free(bn);
        }
    }
    printf("[PASS] MFi identity loaded, private key matches certificate (P-256)\n");

    uint8_t chal[32], sig[80], tampered[80];
    if (RAND_bytes(chal, sizeof(chal)) != 1) {
        printf("[FAIL] RAND_bytes\n");
        mfi_identity_free(&m);
        return 1;
    }
    size_t siglen = sizeof(sig);
    if (mfi_identity_sign_challenge(&m, chal, sig, &siglen) == 0 && siglen > 0 &&
        mfi_identity_verify_challenge(&m, chal, sig, siglen) == 0) {
        printf("[PASS] NONEwithECDSA sign/verify over 32-byte challenge (%zu bytes DER)\n", siglen);
        memcpy(tampered, sig, siglen);
        tampered[siglen - 1] ^= 0x01;
        if (mfi_identity_verify_challenge(&m, chal, tampered, siglen) != 0) {
            printf("[PASS] tampered signature rejected\n");
        } else {
            printf("[FAIL] tampered signature accepted\n");
            fails++;
        }
        uint8_t chal2[32];
        memcpy(chal2, chal, 32);
        chal2[0] ^= 0x01;
        if (mfi_identity_verify_challenge(&m, chal2, sig, siglen) != 0) {
            printf("[PASS] wrong challenge rejected\n");
        } else {
            printf("[FAIL] wrong challenge accepted\n");
            fails++;
        }
    } else {
        printf("[FAIL] NONEwithECDSA sign/verify\n");
        fails++;
    }
    printf("  p7b blob: %zu bytes (iAP2 AuthenticationPath payload)\n", m.p7b_len);
    mfi_identity_free(&m);
    return fails;
}
