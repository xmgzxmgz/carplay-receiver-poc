#ifndef MFI_IDENTITY_H
#define MFI_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

/*
 * MFi accessory identity (iAP2 / CarPlay).
 *
 * Loaded from the two files Apple's iAP2 auth exchange expects:
 *   certificate.p7b  - PKCS#7 signedData holding the accessory X.509 cert (Apple Accessories CA)
 *   identity.pk8     - PKCS#8 DER, EC P-256 private key paired with that cert
 *
 * The private key is used for NONEwithECDSA (raw P-256 ECDSA) over a 32-byte
 * challenge sent by the iPhone; the result is a DER-encoded ECDSA signature.
 *
 * NOTE: the identity files are deliberately NOT tracked in git (see .gitignore).
 */
typedef struct {
    EVP_PKEY *priv;      /* P-256 private key parsed from identity.pk8 */
    X509 *cert;          /* accessory certificate extracted from certificate.p7b */
    uint8_t *p7b;        /* raw PKCS#7 DER, sent as iAP2 AuthenticationPath blob */
    size_t p7b_len;
    int loaded;
} mfi_identity;

/* Returns 0 on success. Fails if the key does not match the certificate. */
int mfi_identity_load(mfi_identity *m, const char *p7b_path, const char *pk8_path);
void mfi_identity_free(mfi_identity *m);

/* NONEwithECDSA over the 32-byte challenge. sig_der must hold >= 80 bytes. */
int mfi_identity_sign_challenge(const mfi_identity *m, const uint8_t challenge[32], uint8_t *sig_der,
                                size_t *sig_len);
int mfi_identity_verify_challenge(const mfi_identity *m, const uint8_t challenge[32], const uint8_t *sig_der,
                                  size_t sig_len);

/* Prints cert subject/serial + key-match + sign/verify/tamper check. Returns number of FAILs. */
int mfi_identity_selftest(const char *p7b_path, const char *pk8_path);

#endif
