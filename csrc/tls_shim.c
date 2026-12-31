/**
 * \file tls_shim.c
 *
 * \brief The TLS of the client, with the stack of mbed TLS.
 *
 * The socket belongs to the caller, so the marks that the client sets on
 * the traffic keep their meaning.
 */
#include "tls_shim.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

/**
 * \brief The messages of the client, without the printf of the library.
 *
 * The library of C would bring its printf, that is 20 KB of the binary
 * that the client does not need: the messages of the client go with a
 * formatter of its own, that knows the few formats that are used.
 */
static size_t tnb_vformat(char *out, size_t size, const char *format, va_list ap) {
    size_t len = 0;

    while (*format != '\0' && len < size - 1) {
        if (*format != '%') {
            out[len++] = *format++;
            continue;
        }
        format++;
        if (*format == '\0') {
            break;
        }
        int zero = 0;
        int width = 0;
        while (*format == '0') {
            zero = 1;
            format++;
        }
        while (*format >= '0' && *format <= '9') {
            width = width * 10 + (*format - '0');
            format++;
        }
        char tmp[32];
        int n = 0;
        switch (*format) {
            case 's': {
                const char *s = va_arg(ap, const char *);
                if (s == NULL) {
                    s = "(null)";
                }
                while (*s != '\0' && len < size - 1) {
                    out[len++] = *s++;
                }
                format++;
                continue;
            }
            case 'c':
                tmp[n++] = (char) va_arg(ap, int);
                break;
            case 'd': {
                int v = va_arg(ap, int);
                unsigned int u = v < 0 ? (unsigned int) (-v) : (unsigned int) v;
                if (v < 0 && n < (int) sizeof(tmp) - 1) {
                    tmp[n++] = '-';
                }
                char digits[12];
                int d = 0;
                do {
                    digits[d++] = (char) ('0' + (u % 10));
                    u /= 10;
                } while (u != 0 && d < (int) sizeof(digits));
                while (d > 0 && n < (int) sizeof(tmp) - 1) {
                    tmp[n++] = digits[--d];
                }
                break;
            }
            case 'x': {
                unsigned int u = va_arg(ap, unsigned int);
                char digits[9];
                int d = 0;
                do {
                    digits[d++] = "0123456789abcdef"[u & 0xf];
                    u >>= 4;
                } while (u != 0 && d < (int) sizeof(digits));
                while (d > 0 && n < (int) sizeof(tmp) - 1) {
                    tmp[n++] = digits[--d];
                }
                break;
            }
            case '%':
                tmp[n++] = '%';
                break;
            default:
                tmp[n++] = '%';
                tmp[n++] = *format;
                break;
        }
        for (int i = n; i < width && len < size - 1; i++) {
            out[len++] = zero ? '0' : ' ';
        }
        for (int i = 0; i < n && len < size - 1; i++) {
            out[len++] = tmp[i];
        }
        if (*format != '\0') {
            format++;
        }
    }
    out[len] = '\0';
    return len;
}

/** The formatter into a buffer. */
static void tnb_format(char *out, size_t size, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    tnb_vformat(out, size, format, ap);
    va_end(ap);
}

/** The formatter of the messages of the library, that go to the error. */
int tnb_platform_printf(const char *format, ...) {
    char out[512];
    va_list ap;
    va_start(ap, format);
    tnb_vformat(out, sizeof(out), format, ap);
    va_end(ap);

    if (getenv("TNB_DEBUG_TLS") != NULL) {
        ssize_t written = write(2, out, strlen(out));
        (void) written;
    }
    return (int) strlen(out);
}

/** The name of an error of the library, with the few that the client sees. */
static const char *tnb_strerror(int code) {
    switch (code) {
        case MBEDTLS_ERR_SSL_WANT_READ:
            return "the connection wants to read";
        case MBEDTLS_ERR_SSL_WANT_WRITE:
            return "the connection wants to write";
        case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
            return "the server closed the connection";
        case MBEDTLS_ERR_SSL_CLIENT_RECONNECT:
            return "the server asks for a new connection";
        case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE:
            return "the server sent a fatal alert";
        case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE:
            return "the handshake failed";
        case MBEDTLS_ERR_SSL_CA_CHAIN_REQUIRED:
            return "the server did not send its certificate";
        case MBEDTLS_ERR_SSL_BAD_INPUT_DATA:
            return "the data of the server is not valid";
        case MBEDTLS_ERR_SSL_INVALID_RECORD:
            return "the record of the server is not valid";
        case MBEDTLS_ERR_SSL_ALLOC_FAILED:
            return "there was no memory for the connection";
        case MBEDTLS_ERR_SSL_INTERNAL_ERROR:
            return "the library had an internal error";
        case MBEDTLS_ERR_SSL_NO_RNG:
            return "there was no random for the handshake";
        case MBEDTLS_ERR_NET_SEND_FAILED:
            return "the data could not be sent";
        case MBEDTLS_ERR_NET_RECV_FAILED:
            return "the data could not be received";
        case MBEDTLS_ERR_SSL_TIMEOUT:
            return "the server did not answer in time";
        case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED:
            return "the certificate of the server is not trusted";
        case MBEDTLS_ERR_ENTROPY_NO_SOURCES_DEFINED:
            return "there was no random in the system";
        default:
            return NULL;
    }
}

/** The name of an error, with its number when it is not a known one. */
static void tnb_error_text(int code, char *out, size_t len) {
    const char *text = tnb_strerror(code);
    if (text != NULL) {
        tnb_format(out, len, "%s", text);
        return;
    }
    tnb_format(out, len, "the error 0x%04x", (unsigned int) -code);
}

/** Writes a line in the standard error, for the debug of the library. */
static void tnb_debug(const char *text) {
    if (getenv("TNB_DEBUG_TLS") == NULL) {
        return;
    }
    ssize_t written = write(2, text, strlen(text));
    (void) written;
}


/** The context of the input and the output of the stack. */
struct net_ctx {
    int fd;
    /** The last call ended without data: by the timeout or by a signal. */
    int gave_up;
};

/** The state of a connection. */
struct tnb_tls {
    mbedtls_ssl_config config;
    mbedtls_ssl_context context;
    mbedtls_x509_crt roots;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context random;
    /** The socket of the caller, for the input and the output. */
    struct net_ctx net;
    /** The socket of the caller. */
    int fd;
    char error[256];
};

/** The socket of the connection. */
static int net_fd(void *ctx) {
    return ((struct net_ctx *)ctx)->fd;
}

/** Sends bytes over the socket of the caller. */
static int net_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = net_fd(ctx);
    ssize_t n;
    if (fd < 0) {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    n = send(fd, buf, len, MSG_NOSIGNAL);
    if (n < 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR) {
            ((struct net_ctx *)ctx)->gave_up = 1;
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (getenv("TNB_DEBUG_TLS") != NULL) {
            tnb_debug("tls: the write failed\n");
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return (int)n;
}

/** Receives bytes from the socket of the caller. */
static int net_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = net_fd(ctx);
    ssize_t n;
    if (fd < 0) {
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    n = recv(fd, buf, len, 0);
    if (n < 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR) {
            ((struct net_ctx *)ctx)->gave_up = 1;
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        if (getenv("TNB_DEBUG_TLS") != NULL) {
            tnb_debug("tls: the read failed\n");
        }
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (n == 0 && getenv("TNB_DEBUG_TLS") != NULL) {
        tnb_debug("tls: the server closed the connection\n");
    }
    if (n == 0) {
        return MBEDTLS_ERR_NET_CONN_RESET;
    }
    return (int)n;
}

/** The error of the last failure, when the state is already gone. */
static char last_error[256];

/** The name of the last error. */
static void set_error(tnb_tls *tls, int code) {
    if (tls == NULL) {
        return;
    }
    tnb_error_text(code, tls->error, sizeof(tls->error));
}

/** The number of certificates of the trust store of the system. */
int tnb_tls_roots_count(void) {
    return 0;
}

/**
 * \brief Adds a certificate of the trust store, in DER.
 */
int tnb_tls_add_root(tnb_tls *tls, const unsigned char *der, size_t len) {
    int ret;
    if (tls == NULL) {
        return -1;
    }
    ret = mbedtls_x509_crt_parse_der(&tls->roots, der, len);
    if (ret != 0) {
        char msg[128];
        tnb_error_text(ret, msg, sizeof(msg));
        tnb_format(last_error, sizeof(last_error), "the certificate was not parsed: %s", msg);
    }
    return ret;
}

/** Creates the state of a connection. */
tnb_tls *tnb_tls_new(void) {
    tnb_tls *tls = calloc(1, sizeof(tnb_tls));
    if (tls == NULL) {
        return NULL;
    }
    mbedtls_ssl_config_init(&tls->config);
    mbedtls_ssl_init(&tls->context);
    mbedtls_x509_crt_init(&tls->roots);
    mbedtls_entropy_init(&tls->entropy);
    mbedtls_ctr_drbg_init(&tls->random);
    mbedtls_ctr_drbg_seed(&tls->random, mbedtls_entropy_func, &tls->entropy,
                           (const unsigned char *)"thinnetbird", 11);
    tls->fd = -1;
    return tls;
}

/**
 * \brief Accepts a certificate that is not valid yet.
 *
 * A device without a battery starts with a clock that is behind, and it may
 * need the tunnel to set it. An expired certificate is refused: no clock that
 * is behind makes a valid one look expired.
 */
static int accept_early(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    (void) ctx;
    (void) crt;
    (void) depth;
    *flags &= ~(uint32_t) MBEDTLS_X509_BADCERT_FUTURE;
    return 0;
}

/** Does the handshake of TLS over a socket. */
int tnb_tls_handshake(tnb_tls *tls, int fd, const char *host, const char *alpn, int verify) {
    int ret = 0;

    if (tls == NULL) {
        return -1;
    }

    ret = mbedtls_ssl_config_defaults(&tls->config, MBEDTLS_SSL_IS_CLIENT,
                                      MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        set_error(tls, ret);
        goto cleanup;
    }
    mbedtls_ssl_conf_rng(&tls->config, mbedtls_ctr_drbg_random, &tls->random);
    if (alpn != NULL && alpn[0] != '\0') {
        const char *protocols[2];
        protocols[0] = alpn;
        protocols[1] = NULL;
        mbedtls_ssl_conf_alpn_protocols(&tls->config, protocols);
    }
    if (verify) {
        mbedtls_ssl_conf_authmode(&tls->config, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&tls->config, &tls->roots, NULL);
        mbedtls_ssl_conf_verify(&tls->config, accept_early, NULL);
    } else {
        mbedtls_ssl_conf_authmode(&tls->config, MBEDTLS_SSL_VERIFY_NONE);
    }

    mbedtls_ssl_conf_dbg(&tls->config, NULL, NULL);
    ret = mbedtls_ssl_setup(&tls->context, &tls->config);
    if (ret != 0) {
        set_error(tls, ret);
        goto cleanup;
    }
    ret = mbedtls_ssl_set_hostname(&tls->context, host);
    if (ret == 0 && getenv("TNB_DEBUG_TLS") != NULL) {
        tnb_debug("tls: the name of the server was set\n");
    }
    if (ret != 0) {
        set_error(tls, ret);
        goto cleanup;
    }
    /* The socket of the caller is the one of the stack. */
    tls->fd = fd;
    tls->net.fd = fd;
    mbedtls_ssl_set_bio(&tls->context, &tls->net, net_send, net_recv, NULL);

    while ((ret = mbedtls_ssl_handshake(&tls->context)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (!tls->net.gave_up) {
                continue;
            }
            ret = MBEDTLS_ERR_SSL_TIMEOUT;
        }
        set_error(tls, ret);
        if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
            (mbedtls_ssl_get_verify_result(&tls->context) & MBEDTLS_X509_BADCERT_EXPIRED)) {
            tnb_format(tls->error, sizeof(tls->error), "%s",
                       "the certificate of the server has expired, or the clock is ahead");
        }
        tnb_platform_printf("tls: the handshake failed with %d (0x%04x)\n", ret,
                            (unsigned int) -ret);
        goto cleanup;
    }

    return 0;

cleanup:
    if (ret != 0 && tls->error[0] == '\0') {
        set_error(tls, ret);
    }
    if (ret != 0) {
        tnb_format(last_error, sizeof(last_error), "%s", tls->error);
    }
    return ret == 0 ? -1 : ret;
}

/** Reads bytes from the connection. */
long tnb_tls_read(tnb_tls *tls, unsigned char *buf, size_t len) {
    int ret;
    if (tls == NULL) {
        return -1;
    }
    ret = mbedtls_ssl_read(&tls->context, buf, len);
    if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        return 0;
    }
    if (ret < 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            return -1;
        }
        set_error(tls, ret);
        return -1;
    }
    return ret;
}

/** Writes bytes to the connection. */
long tnb_tls_write(tnb_tls *tls, const unsigned char *buf, size_t len) {
    int ret;
    if (tls == NULL) {
        return -1;
    }
    ret = mbedtls_ssl_write(&tls->context, buf, len);
    if (ret < 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            return -1;
        }
        set_error(tls, ret);
        return -1;
    }
    return ret;
}

/** The last error of the connection, with its name. */
const char *tnb_tls_error(tnb_tls *tls) {
    if (tls == NULL) {
        return last_error[0] != '\0' ? last_error : "the connection is not open";
    }
    return tls->error[0] != '\0' ? tls->error : "no error";
}

/** Frees the connection. */
void tnb_tls_free(tnb_tls *tls) {
    if (tls == NULL) {
        return;
    }
    mbedtls_ssl_free(&tls->context);
    mbedtls_ssl_config_free(&tls->config);
    mbedtls_x509_crt_free(&tls->roots);
    mbedtls_ctr_drbg_free(&tls->random);
    mbedtls_entropy_free(&tls->entropy);
    free(tls);
}

/**
 * \brief The SHA-256 of the data.
 *
 * The hash of the library of Rust costs 9 KB of the binary, and the one of
 * the stack of TLS is already there.
 */
void tnb_sha256(const unsigned char *data, size_t len, unsigned char out[32]) {
    mbedtls_sha256_context ctx;

    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, data, len);
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
}

static size_t der_integer(unsigned char *out, const unsigned char *value, size_t len) {
    while (len > 1 && value[0] == 0) {
        value++;
        len--;
    }
    size_t pad = (len > 0 && (value[0] & 0x80) != 0) ? 1 : 0;
    out[0] = 0x02;
    out[1] = (unsigned char)(len + pad);
    if (pad) {
        out[2] = 0;
    }
    memcpy(out + 2 + pad, value, len);
    return 2 + pad + len;
}

/** Verifies an RS256 or ES256 JWT signature. */
int tnb_verify_jwt(const unsigned char *key, size_t key_len,
                   const unsigned char hash[32],
                   const unsigned char *sig, size_t sig_len, int alg) {
    unsigned char der[80];
    const unsigned char *signature = sig;
    size_t signature_len = sig_len;
    int ret;

    if (alg == 2) {
        if (sig_len != 64) {
            return -1;
        }
        size_t r = der_integer(der + 2, sig, 32);
        size_t s = der_integer(der + 2 + r, sig + 32, 32);
        der[0] = 0x30;
        der[1] = (unsigned char)(r + s);
        signature = der;
        signature_len = 2 + r + s;
    }
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    ret = mbedtls_pk_parse_public_key(&pk, key, key_len);
    if (ret == 0) {
        ret = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32,
                                signature, signature_len);
    }
    mbedtls_pk_free(&pk);
    return ret == 0 ? 0 : -1;
}
