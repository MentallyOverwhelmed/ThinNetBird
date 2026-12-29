/**
 * \file tls_shim.h
 *
 * \brief The TLS of the client, with the stack of mbed TLS.
 *
 * The client of NetBird speaks TLS with the management server, the
 * signal server and the relay server. The stack of mbed TLS is a library
 * in C, so this file wraps the parts that the client needs and hides the
 * structures of the library behind an opaque pointer.
 */
#ifndef TNB_TLS_SHIM_H
#define TNB_TLS_SHIM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief The SHA-256 of the data.
 *
 * The hash of the library of Rust costs 9 KB of the binary, and the one of
 * the stack of TLS is already there.
 *
 * \param data  The data of the hash.
 * \param len   The size of the data.
 * \param out   The hash, of 32 bytes.
 */
void tnb_sha256(const unsigned char *data, size_t len, unsigned char out[32]);

/**
 * \brief Verifies an RS256 or ES256 JWT signature.
 *
 * \param key The public key in SubjectPublicKeyInfo DER.
 * \param hash The SHA-256 of the signed input, 32 bytes.
 * \param alg 1 for RSA PKCS#1 v1.5, 2 for ECDSA P-256 (raw r || s).
 * \return 0 when the signature is valid, -1 otherwise.
 */
int tnb_verify_jwt(const unsigned char *key, size_t key_len,
                   const unsigned char hash[32],
                   const unsigned char *sig, size_t sig_len, int alg);

/**
 * \brief The state of a TLS connection.
 *
 * The pointer is opaque for the caller: it holds the configuration, the
 * context and the certificate of the server.
 */
typedef struct tnb_tls tnb_tls;

/**
 * \brief Creates the state of a connection.
 *
 * The client adds the certificates of the trust store to it before the
 * handshake.
 */
tnb_tls *tnb_tls_new(void);

/**
 * \brief Does the handshake of TLS over a socket.
 *
 * The socket belongs to the caller, so the client keeps the control of
 * it (the mark of the traffic, for example).
 *
 * \param tls The state of the connection, created with tnb_tls_new().
 * \param fd The socket, already connected.
 * \param host The name of the server, for the name of the certificate.
 * \param alpn The protocol of the application layer, "h2" or "http/1.1".
 * \param verify Whether the certificate of the server is verified.
 *
 * \return 0 on success, or the error of the step that failed.
 */
int tnb_tls_handshake(tnb_tls *tls, int fd, const char *host, const char *alpn, int verify);

/**
 * \brief Reads bytes from the connection.
 *
 * \return The number of bytes read, 0 at the end of the stream, or a
 * negative value with the error of the step that failed.
 */
long tnb_tls_read(tnb_tls *tls, unsigned char *buf, size_t len);

/**
 * \brief Writes bytes to the connection.
 *
 * \return The number of bytes written, or a negative value with the
 * error of the step that failed.
 */
long tnb_tls_write(tnb_tls *tls, const unsigned char *buf, size_t len);

/**
 * \brief The last error of the connection, with its name.
 */
const char *tnb_tls_error(tnb_tls *tls);

/**
 * \brief Frees the connection.
 */
void tnb_tls_free(tnb_tls *tls);

/**
 * \brief The number of certificates of the trust store of the system.
 */
int tnb_tls_roots_count(void);

/**
 * \brief Adds a certificate of the trust store, in DER.
 */
int tnb_tls_add_root(tnb_tls *tls, const unsigned char *der, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* TNB_TLS_SHIM_H */
