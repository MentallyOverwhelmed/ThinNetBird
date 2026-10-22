/**
 * \file x25519.h
 *
 * \brief The curve of X25519, the key exchange of the client.
 */
#ifndef TNB_X25519_H
#define TNB_X25519_H

#ifdef __cplusplus
extern "C" {
#endif

/** The size of a key of the curve. */
#define TNB_KEY_SIZE 32

/**
 * \brief The secret that a private key and a public one share.
 *
 * \param out   The secret, of 32 bytes.
 * \param priv  The private key, of 32 bytes.
 * \param pub   The public key of the other one, of 32 bytes.
 *
 * \return 0 when it worked, and a negative number when it failed.
 */
int tnb_x25519(unsigned char out[TNB_KEY_SIZE], const unsigned char priv[TNB_KEY_SIZE],
               const unsigned char pub[TNB_KEY_SIZE]);

/**
 * \brief The public key of a private one.
 *
 * \param out   The public key, of 32 bytes.
 * \param priv  The private key, of 32 bytes.
 *
 * \return 0 when it worked, and a negative number when it failed.
 */
int tnb_x25519_public(unsigned char out[TNB_KEY_SIZE], const unsigned char priv[TNB_KEY_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* TNB_X25519_H */
