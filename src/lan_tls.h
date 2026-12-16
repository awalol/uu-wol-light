#ifndef UU_LAN_TLS_H
#define UU_LAN_TLS_H
#include <stddef.h>

struct lan_tls;
struct lan_tls_conn;

/* One process-local self-signed certificate and freshly generated P-256 key. */
struct lan_tls *lan_tls_create(void);
void lan_tls_free(struct lan_tls *);
#define lan_tls_new lan_tls_create
#define lan_tls_destroy lan_tls_free

/* The caller owns fd and must close it, including after an accept failure.
   This changes fd to nonblocking. All operations share a 2-second deadline. */
struct lan_tls_conn *lan_tls_accept(struct lan_tls *, int fd);
int lan_tls_read(struct lan_tls_conn *, void *, size_t);
/* Write the entire response and flush records: 0 on success, -1 on failure. */
int lan_tls_write(struct lan_tls_conn *, const void *, size_t);
void lan_tls_conn_free(struct lan_tls_conn *);
#endif
