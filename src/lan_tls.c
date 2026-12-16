#define _POSIX_C_SOURCE 200809L
#include "lan_tls.h"
#include <bearssl.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct lan_tls {
    br_ec_private_key key;
    br_x509_certificate chain;
    unsigned char scalar[32], certificate[512];
};
struct lan_tls_conn {
    int fd;
    uint64_t deadline;
    br_ssl_server_context ssl;
    unsigned char input[BR_SSL_BUFSIZE_INPUT], output[2048];
};

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (uint64_t)ts.tv_sec * 1000 + (unsigned)ts.tv_nsec / 1000000;
}

/* Small backwards DER writer; every write checks the fixed buffer boundary. */
struct der { unsigned char *begin, *p; int failed; };
static void bytes(struct der *d, const void *p, size_t n) {
    if (d->failed || n > (size_t)(d->p - d->begin)) { d->failed = 1; return; }
    d->p -= n;
    memcpy(d->p, p, n);
}
static void length(struct der *d, size_t n) {
    unsigned char out[4]; size_t count = 1;
    if (n < 128) out[0] = (unsigned char)n;
    else if (n < 256) { out[0] = 0x81; out[1] = (unsigned char)n; count = 2; }
    else if (n < 65536) {
        out[0] = 0x82; out[1] = (unsigned char)(n >> 8); out[2] = (unsigned char)n; count = 3;
    } else { d->failed = 1; return; }
    bytes(d, out, count);
}
static void wrap(struct der *d, unsigned char tag, unsigned char *end) {
    length(d, (size_t)(end - d->p)); bytes(d, &tag, 1);
}
static void tlv(struct der *d, unsigned char tag, const void *p, size_t n) {
    bytes(d, p, n); length(d, n); bytes(d, &tag, 1);
}
static void sig_algorithm(struct der *d) {
    static const unsigned char oid[] = {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
    unsigned char *end = d->p;
    tlv(d, 6, oid, sizeof oid); wrap(d, 0x30, end);
}
static void name(struct der *d) {
    static const unsigned char cn[] = {0x55,0x04,0x03};
    unsigned char *end = d->p;
    tlv(d, 0x0c, "UU", 2); tlv(d, 6, cn, sizeof cn);
    wrap(d, 0x30, end); wrap(d, 0x31, end); wrap(d, 0x30, end);
}
static int random_seed(unsigned char *seed, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < n) {
        ssize_t k = read(fd, seed + done, n - done);
        if (k > 0) done += (size_t)k;
        else if (k < 0 && errno == EINTR) continue;
        else { close(fd); return -1; }
    }
    close(fd); return 0;
}

static int make_certificate(struct lan_tls *ctx) {
    static const unsigned char ec_public[] = {0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
    static const unsigned char p256[] = {0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
    unsigned char seed[48], public_key[66] = {0}, serial[17] = {0};
    unsigned char tbs[384], signature[80], digest[32], bit_signature[81];
    br_hmac_drbg_context rng;
    br_ec_public_key pk;
    br_sha256_context hash;
    if (random_seed(seed, sizeof seed)) return -1;
    br_hmac_drbg_init(&rng, &br_sha256_vtable, seed, sizeof seed);
    if (br_ec_keygen(&rng.vtable, &br_ec_p256_m15, &ctx->key,
                    ctx->scalar, BR_EC_secp256r1) != sizeof ctx->scalar ||
        br_ec_compute_pub(&br_ec_p256_m15, &pk, public_key + 1, &ctx->key) != 65)
        return -1;
    memcpy(serial + 1, seed, 16); serial[1] |= 0x80;
    memset(seed, 0, sizeof seed);
    struct der d = {.begin = tbs, .p = tbs + sizeof tbs};
    unsigned char *end = d.p, *spki_end = d.p;
    tlv(&d, 3, public_key, sizeof public_key);
    unsigned char *alg_end = d.p;
    tlv(&d, 6, p256, sizeof p256); tlv(&d, 6, ec_public, sizeof ec_public);
    wrap(&d, 0x30, alg_end); wrap(&d, 0x30, spki_end);
    name(&d);
    unsigned char *validity_end = d.p;
    /* Phones validate their current time; routers may start without an RTC.
       Both dates are within the X.509 UTCTime range. */
    tlv(&d, 0x17, "491231235959Z", 13);
    tlv(&d, 0x17, "200101000000Z", 13);
    wrap(&d, 0x30, validity_end);
    name(&d); sig_algorithm(&d); tlv(&d, 2, serial, sizeof serial);
    unsigned char version = 2, *version_end = d.p;
    tlv(&d, 2, &version, 1); wrap(&d, 0xa0, version_end);
    wrap(&d, 0x30, end);
    if (d.failed) { errno = EOVERFLOW; return -1; }
    size_t tbs_len = (size_t)(end - d.p);
    br_sha256_init(&hash); br_sha256_update(&hash, d.p, tbs_len);
    br_sha256_out(&hash, digest);
    size_t sig_len = br_ecdsa_i15_sign_asn1(&br_ec_p256_m15, &br_sha256_vtable,
                                          digest, &ctx->key, signature);
    if (!sig_len || sig_len > sizeof signature) { errno = EIO; return -1; }
    bit_signature[0] = 0; memcpy(bit_signature + 1, signature, sig_len);
    struct der cert = {.begin = ctx->certificate,
                       .p = ctx->certificate + sizeof ctx->certificate};
    unsigned char *cert_end = cert.p;
    tlv(&cert, 3, bit_signature, sig_len + 1);
    sig_algorithm(&cert); bytes(&cert, d.p, tbs_len); wrap(&cert, 0x30, cert_end);
    if (cert.failed) { errno = EOVERFLOW; return -1; }
    ctx->chain.data_len = (size_t)(cert_end - cert.p);
    memmove(ctx->certificate, cert.p, ctx->chain.data_len);
    ctx->chain.data = ctx->certificate;
    memset(&rng, 0, sizeof rng);
    return 0;
}

struct lan_tls *lan_tls_create(void) {
    struct lan_tls *ctx = calloc(1, sizeof *ctx);
    if (!ctx) return NULL;
    if (make_certificate(ctx)) { lan_tls_free(ctx); return NULL; }
    return ctx;
}
void lan_tls_free(struct lan_tls *ctx) {
    if (!ctx) return;
    /* Volatile stores prevent optimization from retaining the private scalar. */
    volatile unsigned char *p = (volatile unsigned char *)ctx;
    for (size_t n = sizeof *ctx; n; --n) *p++ = 0;
    free(ctx);
}

static int pump(struct lan_tls_conn *io) {
    unsigned state = br_ssl_engine_current_state(&io->ssl.eng);
    if (state & BR_SSL_CLOSED) { errno = ECONNRESET; return -1; }
    struct pollfd p = {.fd = io->fd};
    if (state & BR_SSL_SENDREC) p.events |= POLLOUT;
    if (state & BR_SSL_RECVREC) p.events |= POLLIN;
    if (!p.events) { errno = EPROTO; return -1; }
    int r;
    for (;;) {
        uint64_t now = now_ms();
        if (now >= io->deadline) { errno = ETIMEDOUT; return -1; }
        r = poll(&p, 1, (int)(io->deadline - now));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { if (!r) errno = ETIMEDOUT; return -1; }
        if (p.revents & (POLLNVAL | POLLERR)) { errno = EIO; return -1; }
        break;
    }
    size_t n; unsigned char *buf; ssize_t k;
    if ((p.revents & POLLOUT) && (state & BR_SSL_SENDREC)) {
        buf = br_ssl_engine_sendrec_buf(&io->ssl.eng, &n);
        k = send(io->fd, buf, n, MSG_NOSIGNAL);
        if (k > 0) { br_ssl_engine_sendrec_ack(&io->ssl.eng, (size_t)k); return 1; }
        if (k < 0 && (errno == EINTR || errno == EAGAIN)) return 1;
        return -1;
    }
    if ((p.revents & (POLLIN | POLLHUP)) && (state & BR_SSL_RECVREC)) {
        buf = br_ssl_engine_recvrec_buf(&io->ssl.eng, &n);
        k = recv(io->fd, buf, n, 0);
        if (k > 0) { br_ssl_engine_recvrec_ack(&io->ssl.eng, (size_t)k); return 1; }
        if (k < 0 && (errno == EINTR || errno == EAGAIN)) return 1;
    }
    errno = ECONNRESET; return -1;
}

struct lan_tls_conn *lan_tls_accept(struct lan_tls *ctx, int fd) {
    static const uint16_t suites[] = {
        BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    };
    if (!ctx || fd < 0) { errno = EINVAL; return NULL; }
    struct lan_tls_conn *io = calloc(1, sizeof *io);
    if (!io) return NULL;
    io->fd = fd; io->deadline = now_ms() + 2000;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) goto fail;
    br_ssl_server_zero(&io->ssl);
    br_ssl_engine_set_versions(&io->ssl.eng, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_suites(&io->ssl.eng, suites, sizeof suites / sizeof suites[0]);
    br_ssl_server_set_single_ec(&io->ssl, &ctx->chain, 1, &ctx->key,
                               BR_KEYTYPE_SIGN, BR_KEYTYPE_EC,
                               &br_ec_p256_m15, &br_ecdsa_i15_sign_asn1);
    br_ssl_engine_set_ec(&io->ssl.eng, &br_ec_p256_m15);
    br_ssl_engine_set_hash(&io->ssl.eng, br_sha256_ID, &br_sha256_vtable);
    br_ssl_engine_set_hash(&io->ssl.eng, br_sha384_ID, &br_sha384_vtable);
    br_ssl_engine_set_hash(&io->ssl.eng, br_sha512_ID, &br_sha512_vtable);
    br_ssl_engine_set_prf_sha256(&io->ssl.eng, &br_tls12_sha256_prf);
    br_ssl_engine_set_default_aes_gcm(&io->ssl.eng);
    br_ssl_engine_set_buffers_bidi(&io->ssl.eng, io->input, sizeof io->input,
                                  io->output, sizeof io->output);
    if (!br_ssl_server_reset(&io->ssl)) { errno = EIO; goto fail; }
    while (!(br_ssl_engine_current_state(&io->ssl.eng) & BR_SSL_SENDAPP)) {
        if (pump(io) < 0) goto fail;
    }
    return io;
fail:
    lan_tls_conn_free(io); return NULL;
}
int lan_tls_read(struct lan_tls_conn *io, void *dst, size_t n) {
    if (!io || (!dst && n) || n > INT_MAX) { errno = EINVAL; return -1; }
    if (!n) return 0;
    for (;;) {
        if (now_ms() >= io->deadline) { errno = ETIMEDOUT; return -1; }
        unsigned state = br_ssl_engine_current_state(&io->ssl.eng);
        if (state & BR_SSL_RECVAPP) {
            size_t k; unsigned char *p = br_ssl_engine_recvapp_buf(&io->ssl.eng, &k);
            if (k > n) k = n;
            memcpy(dst, p, k); br_ssl_engine_recvapp_ack(&io->ssl.eng, k);
            return (int)k;
        }
        if (pump(io) < 0) return -1;
    }
}
int lan_tls_write(struct lan_tls_conn *io, const void *data, size_t n) {
    if (!io || (!data && n)) { errno = EINVAL; return -1; }
    const unsigned char *p = data;
    while (n) {
        if (now_ms() >= io->deadline) { errno = ETIMEDOUT; return -1; }
        unsigned state = br_ssl_engine_current_state(&io->ssl.eng);
        if (!(state & BR_SSL_SENDAPP)) { if (pump(io) < 0) return -1; continue; }
        size_t k; unsigned char *buf = br_ssl_engine_sendapp_buf(&io->ssl.eng, &k);
        if (k > n) k = n;
        memcpy(buf, p, k); br_ssl_engine_sendapp_ack(&io->ssl.eng, k);
        p += k; n -= k;
    }
    br_ssl_engine_flush(&io->ssl.eng, 0);
    while (br_ssl_engine_current_state(&io->ssl.eng) & BR_SSL_SENDREC) {
        if (pump(io) < 0) return -1;
    }
    if (br_ssl_engine_current_state(&io->ssl.eng) & BR_SSL_CLOSED) {
        errno = ECONNRESET; return -1;
    }
    return 0;
}
void lan_tls_conn_free(struct lan_tls_conn *io) {
    if (!io) return;
    free(io);
}
