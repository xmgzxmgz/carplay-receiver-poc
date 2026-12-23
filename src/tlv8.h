#ifndef TLV8_H
#define TLV8_H

#include <stddef.h>
#include <stdint.h>

/* Apple TLV8: 1-byte type, 1-byte length (<=255), value; fragments >255 bytes
 * are split into consecutive items of the same type. */
typedef struct {
    uint8_t type;
    uint16_t len;
    const uint8_t *value;
} tlv8_item;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} tlv8_buf;

void tlv8_buf_init(tlv8_buf *b);
void tlv8_buf_free(tlv8_buf *b);
int tlv8_put(tlv8_buf *b, uint8_t type, const uint8_t *value, size_t len);
int tlv8_put_u8(tlv8_buf *b, uint8_t type, uint8_t value);
int tlv8_put_u16le(tlv8_buf *b, uint8_t type, uint16_t value);

/* Parse into caller-provided array. Returns item count or -1 on malformed input. */
int tlv8_parse(const uint8_t *data, size_t len, tlv8_item *items, int max_items);

/* Concatenate consecutive items of the same type (TLV8 fragmentation). */
const tlv8_item *tlv8_find(const tlv8_item *items, int count, uint8_t type, uint8_t *scratch, size_t *out_len);

#endif
