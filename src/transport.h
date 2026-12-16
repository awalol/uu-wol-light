#ifndef UU_TRANSPORT_H
#define UU_TRANSPORT_H
#include <stddef.h>
#include <stdint.h>
struct transport;
struct transport *transport_open(const char *, const char *, const char *, int);
int transport_read(struct transport *, void *, size_t, unsigned);
int transport_exact(void *, void *, size_t);
int transport_write(struct transport *, const void *, size_t);
void transport_close(struct transport *);
uint64_t monotonic_ms(void);
#endif
