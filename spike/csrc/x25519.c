/**
 * \file x25519.c
 *
 * \brief The curve of X25519, the key exchange of the client.
 *
 * The library of Rust of the ecosystem brings 40 KB of the field of the
 * curve with it, with the tables of the point base. The stack of TLS
 * already has the arithmetic of the field and the ladder of Montgomery,
 * so the client uses those and the curve costs a few kilobytes.
 */
#include "x25519.h"

#include <string.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/bignum.h"

/** The curve of the key exchange. */
#define TNB_CURVE MBEDTLS_ECP_DP_CURVE25519

/** The random of the library, for the coordinates of the ladder. */
struct tnb_random {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
};

/** The random, ready to be used. */
static int tnb_random_ready(struct tnb_random *random) {
    int ret;

    mbedtls_entropy_init(&random->entropy);
    mbedtls_ctr_drbg_init(&random->drbg);
    ret = mbedtls_ctr_drbg_seed(&random->drbg, mbedtls_entropy_func, &random->entropy,
                                (const unsigned char *) "thinnetbird", 11);
    if (ret != 0) {
        mbedtls_ctr_drbg_free(&random->drbg);
        mbedtls_entropy_free(&random->entropy);
    }
    return ret;
}

/** The random, done. */
static void tnb_random_done(struct tnb_random *random) {
    mbedtls_ctr_drbg_free(&random->drbg);
    mbedtls_entropy_free(&random->entropy);
}

/**
 * \brief The scalar of the curve, with the clamping of RFC 7748.
 *
 * The three low bits go to zero, the high bit goes to zero and the one
 * below it goes to one.
 */
static int tnb_scalar(mbedtls_mpi *d, const unsigned char priv[TNB_KEY_SIZE]) {
    int ret = 0;

    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary_le(d, priv, TNB_KEY_SIZE));
    MBEDTLS_MPI_CHK(mbedtls_mpi_set_bit(d, 0, 0));
    MBEDTLS_MPI_CHK(mbedtls_mpi_set_bit(d, 1, 0));
    MBEDTLS_MPI_CHK(mbedtls_mpi_set_bit(d, 2, 0));
    MBEDTLS_MPI_CHK(mbedtls_mpi_set_bit(d, TNB_KEY_SIZE * 8 - 1, 0));
    MBEDTLS_MPI_CHK(mbedtls_mpi_set_bit(d, TNB_KEY_SIZE * 8 - 2, 1));

cleanup:
    return ret;
}

/** The secret that a private key and a public one share. */
int tnb_x25519(unsigned char out[TNB_KEY_SIZE], const unsigned char priv[TNB_KEY_SIZE],
               const unsigned char pub[TNB_KEY_SIZE]) {
    int ret = 0;
    int random_ready = 0;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_ecp_point r;
    mbedtls_mpi d;
    struct tnb_random random;
    size_t olen = 0;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_ecp_point_init(&r);
    mbedtls_mpi_init(&d);

    MBEDTLS_MPI_CHK(tnb_random_ready(&random));
    random_ready = 1;
    MBEDTLS_MPI_CHK(mbedtls_ecp_group_load(&grp, TNB_CURVE));
    MBEDTLS_MPI_CHK(tnb_scalar(&d, priv));
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_read_binary(&grp, &q, pub, TNB_KEY_SIZE));
    MBEDTLS_MPI_CHK(mbedtls_ecp_mul(&grp, &r, &d, &q, mbedtls_ctr_drbg_random, &random.drbg));
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_write_binary(&grp, &r, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                                   &olen, out, TNB_KEY_SIZE));

cleanup:
    if (random_ready) {
        tnb_random_done(&random);
    }
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&r);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

/** The public key of a private one. */
int tnb_x25519_public(unsigned char out[TNB_KEY_SIZE], const unsigned char priv[TNB_KEY_SIZE]) {
    int ret = 0;
    int random_ready = 0;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point r;
    mbedtls_mpi d;
    struct tnb_random random;
    size_t olen = 0;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&r);
    mbedtls_mpi_init(&d);

    MBEDTLS_MPI_CHK(tnb_random_ready(&random));
    random_ready = 1;
    MBEDTLS_MPI_CHK(mbedtls_ecp_group_load(&grp, TNB_CURVE));
    MBEDTLS_MPI_CHK(tnb_scalar(&d, priv));
    MBEDTLS_MPI_CHK(mbedtls_ecp_mul(&grp, &r, &d, &grp.G, mbedtls_ctr_drbg_random, &random.drbg));
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_write_binary(&grp, &r, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                                   &olen, out, TNB_KEY_SIZE));

cleanup:
    if (random_ready) {
        tnb_random_done(&random);
    }
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&r);
    mbedtls_ecp_group_free(&grp);
    return ret;
}
