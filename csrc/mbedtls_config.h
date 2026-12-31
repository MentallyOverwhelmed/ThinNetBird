/**
 * \file mbedtls_config.h
 *
 * \brief The configuration of the TLS stack of the client.
 *
 * The client only needs TLS 1.2 as a client, with the verification of the
 * certificates of the servers, which have a key of RSA or ECDSA. Everything
 * else is left out, so the library is as small as possible: the curves that
 * are not used and the parts of the protocol that the client does not speak.
 */
#ifndef MBEDTLS_CONFIG_H
#define MBEDTLS_CONFIG_H

/* System support */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_FS_IO
#define MBEDTLS_ERROR_C
#define MBEDTLS_VERSION_C
/* The clock, for the dates of the certificates. */
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE

/* The messages of the library go to a formatter of the client, so the
 * printf of the C library does not have to be linked. */
#define MBEDTLS_PLATFORM_PRINTF_MACRO tnb_platform_printf

/* The formatter, of the client. */
int tnb_platform_printf(const char *format, ...);

/* Modules */
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_ENTROPY_PLATFORM_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_CIPHER_MODE_C

/* Hashes and digests */
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
/* The public authorities sign with SHA-384 and a key of 384 bits. */
#define MBEDTLS_SHA384_C

/* Ciphers */
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C

/* Public key and asymmetric */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_MPI_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_HKDF_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECDSA_C
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED

/* X.509 */
#define MBEDTLS_BASE64_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_CRT_PARSE_RSA
#define MBEDTLS_X509_CRT_VERIFY

/* SSL */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_ALPN
#define MBEDTLS_SSL_TRANSPORT_C
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_SERVER_NAME_INDICATION

#endif /* MBEDTLS_CONFIG_H */
