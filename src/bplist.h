#ifndef BPLIST_H
#define BPLIST_H

#include <stddef.h>
#include <stdint.h>

/* Minimal binary plist (bplist00) writer: enough for AirPlay /info replies
 * (dict with string / integer / bool / data values, arrays optional). */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} bplist_buf;

typedef struct bplist_writer bplist_writer;

bplist_writer *bplist_new(void);
void bplist_free(bplist_writer *w);

/* Top-level must be a dictionary. Values are added in insertion order. */
void bplist_begin_dict(bplist_writer *w);
void bplist_end_dict(bplist_writer *w);
void bplist_add_string(bplist_writer *w, const char *key, const char *value);
void bplist_add_int(bplist_writer *w, const char *key, int64_t value);
void bplist_add_bool(bplist_writer *w, const char *key, int value);
void bplist_add_data(bplist_writer *w, const char *key, const uint8_t *data, size_t len);

/* Serialize to bplist00. Caller frees *out with free(). Returns 0 on success. */
int bplist_serialize(bplist_writer *w, uint8_t **out, size_t *out_len);

#endif
