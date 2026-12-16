#ifndef UU_PB_H
#define UU_PB_H
#include <stddef.h>
#include <stdint.h>

struct pb_out { uint8_t *p; size_t len, cap; int error; };
void pb_init(struct pb_out *, void *, size_t);
void pb_uint(struct pb_out *, unsigned, uint64_t);
void pb_bytes(struct pb_out *, unsigned, const void *, size_t);
void pb_string(struct pb_out *, unsigned, const char *);

typedef int (*pb_read_fn)(void *, void *, size_t);
struct pb_in { pb_read_fn read; void *ctx; size_t left; int error; };
struct pb_field { unsigned number, wire; uint64_t value; size_t len; };
int pb_next(struct pb_in *, struct pb_field *);
int pb_take(struct pb_in *, void *, size_t);
int pb_skip(struct pb_in *, size_t);
struct pb_memory { const uint8_t *p; size_t left; };
int pb_memory_read(void *, void *, size_t);
#endif
