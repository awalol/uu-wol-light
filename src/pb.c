#include "pb.h"
#include <string.h>

void pb_init(struct pb_out *b, void *p, size_t n) {
    *b = (struct pb_out){.p=p, .cap=n};
}
static void put(struct pb_out *b, const void *p, size_t n) {
    if (b->error || n > b->cap - b->len) { b->error = 1; return; }
    if (n) memcpy(b->p + b->len, p, n);
    b->len += n;
}
static void varint(struct pb_out *b, uint64_t n) {
    uint8_t a[10]; size_t k=0;
    do { a[k++] = (uint8_t)(n & 127) | (n > 127 ? 128 : 0); n >>= 7; } while (n);
    put(b, a, k);
}
void pb_uint(struct pb_out *b, unsigned f, uint64_t n) {
    if (!f || f > 0x1fffffff) { b->error=1; return; }
    varint(b, (uint64_t)f << 3); varint(b, n);
}
void pb_bytes(struct pb_out *b, unsigned f, const void *p, size_t n) {
    if (!f || f > 0x1fffffff) { b->error=1; return; }
    varint(b, ((uint64_t)f << 3)|2); varint(b, n); put(b,p,n);
}
void pb_string(struct pb_out *b, unsigned f, const char *s) { pb_bytes(b,f,s,strlen(s)); }
int pb_take(struct pb_in *b, void *p, size_t n) {
    if (b->error || n > b->left || b->read(b->ctx,p,n)) { b->error=1; return -1; }
    b->left -= n; return 0;
}
int pb_skip(struct pb_in *b, size_t n) {
    uint8_t scratch[256];
    if (n > b->left) { b->error=1; return -1; }
    while (n) { size_t k=n < sizeof scratch ? n : sizeof scratch;
        if (pb_take(b,scratch,k)) return -1; n-=k; }
    return 0;
}
static int get_varint(struct pb_in *b, uint64_t *n) {
    *n=0;
    for (unsigned i=0; i<10; ++i) {
        uint8_t c; if (pb_take(b,&c,1)) return -1;
        if (i==9 && (c&254)) { b->error=1; return -1; }
        *n |= (uint64_t)(c&127) << (i*7);
        if (!(c&128)) return 0;
    }
    b->error=1; return -1;
}
int pb_next(struct pb_in *b, struct pb_field *f) {
    uint64_t tag,n;
    if (!b->left) return b->error ? -1 : 0;
    if (get_varint(b,&tag) || tag < 8 || tag >> 3 > 0x1fffffff) { b->error=1; return -1; }
    *f=(struct pb_field){.number=(unsigned)(tag>>3),.wire=(unsigned)(tag&7)};
    switch(f->wire) {
    case 0: if (get_varint(b,&f->value)) return -1; break;
    case 1: f->len=8; break;
    case 2:
        if (get_varint(b,&n) || n > b->left) { b->error=1; return -1; }
        f->len=(size_t)n; break;
    case 5: f->len=4; break;
    default: b->error=1; return -1;
    }
    return 1;
}
int pb_memory_read(void *v, void *p, size_t n) {
    struct pb_memory *m=v;
    if (n>m->left) return -1;
    if (n) memcpy(p,m->p,n);
    m->p+=n; m->left-=n; return 0;
}
