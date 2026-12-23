#include "tlv8.h"

#include <stdlib.h>
#include <string.h>

void tlv8_buf_init(tlv8_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void tlv8_buf_free(tlv8_buf *b) {
    free(b->data);
    tlv8_buf_init(b);
}

static int tlv8_reserve(tlv8_buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return 0;
    size_t cap = b->cap ? b->cap * 2 : 256;
    while (cap < b->len + extra) cap *= 2;
    uint8_t *p = realloc(b->data, cap);
    if (!p) return -1;
    b->data = p;
    b->cap = cap;
    return 0;
}

int tlv8_put(tlv8_buf *b, uint8_t type, const uint8_t *value, size_t len) {
    size_t off = 0;
    do {
        size_t chunk = len - off > 255 ? 255 : len - off;
        if (tlv8_reserve(b, 2 + chunk) != 0) return -1;
        b->data[b->len++] = type;
        b->data[b->len++] = (uint8_t)chunk;
        if (chunk) memcpy(b->data + b->len, value + off, chunk);
        b->len += chunk;
        off += chunk;
    } while (off < len);
    return 0;
}

int tlv8_put_u8(tlv8_buf *b, uint8_t type, uint8_t value) {
    return tlv8_put(b, type, &value, 1);
}

int tlv8_put_u16le(tlv8_buf *b, uint8_t type, uint16_t value) {
    uint8_t v[2] = {(uint8_t)(value & 0xFF), (uint8_t)(value >> 8)};
    return tlv8_put(b, type, v, 2);
}

int tlv8_parse(const uint8_t *data, size_t len, tlv8_item *items, int max_items) {
    int count = 0;
    size_t off = 0;
    while (off + 2 <= len) {
        uint8_t type = data[off];
        uint8_t l = data[off + 1];
        if (off + 2 + l > len) return -1;
        if (count >= max_items) return -1;
        items[count].type = type;
        items[count].len = l;
        items[count].value = data + off + 2;
        count++;
        off += 2 + l;
    }
    if (off != len) return -1;
    return count;
}

const tlv8_item *tlv8_find(const tlv8_item *items, int count, uint8_t type, uint8_t *scratch, size_t *out_len) {
    size_t total = 0;
    for (int i = 0; i < count; i++)
        if (items[i].type == type) total += items[i].len;
    if (total == 0) return NULL;
    /* Fast path: single unfragmented item -> return pointer into original buffer. */
    int first = -1, pieces = 0;
    for (int i = 0; i < count; i++) {
        if (items[i].type == type) {
            if (first < 0) first = i;
            pieces++;
        }
    }
    if (pieces == 1) {
        *out_len = items[first].len;
        return &items[first];
    }
    size_t off = 0;
    for (int i = 0; i < count; i++) {
        if (items[i].type == type) {
            memcpy(scratch + off, items[i].value, items[i].len);
            off += items[i].len;
        }
    }
    *out_len = total;
    return NULL; /* fragmented: result is in scratch */
}
