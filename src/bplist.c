#include "bplist.h"

#include <stdlib.h>
#include <string.h>

typedef enum { OBJ_STRING, OBJ_INT, OBJ_BOOL, OBJ_DATA } obj_kind;

typedef struct {
    obj_kind kind;
    char *str;
    size_t len;
    int64_t ival;
    uint8_t *data;
} bobj;

struct bplist_writer {
    bobj *objs;
    size_t count, cap;
    char **keys;
    size_t *vals;
    size_t pairs, pairs_cap;
};

static size_t add_obj(bplist_writer *w, bobj o) {
    if (w->count == w->cap) {
        w->cap = w->cap ? w->cap * 2 : 32;
        w->objs = realloc(w->objs, w->cap * sizeof(bobj));
    }
    w->objs[w->count] = o;
    return w->count++;
}

static size_t add_string_obj(bplist_writer *w, const char *s) {
    bobj o = {0};
    o.kind = OBJ_STRING;
    o.str = strdup(s);
    o.len = strlen(s);
    return add_obj(w, o);
}

static void add_pair(bplist_writer *w, const char *key, size_t val) {
    if (w->pairs == w->pairs_cap) {
        w->pairs_cap = w->pairs_cap ? w->pairs_cap * 2 : 16;
        w->keys = realloc(w->keys, w->pairs_cap * sizeof(char *));
        w->vals = realloc(w->vals, w->pairs_cap * sizeof(size_t));
    }
    w->keys[w->pairs] = strdup(key);
    w->vals[w->pairs] = val;
    w->pairs++;
}

bplist_writer *bplist_new(void) {
    bplist_writer *w = calloc(1, sizeof(*w));
    /* object 0 = top-level dict placeholder */
    bobj d = {0};
    d.kind = OBJ_DATA; /* placeholder replaced at serialize time */
    add_obj(w, d);
    return w;
}

void bplist_free(bplist_writer *w) {
    if (!w) return;
    for (size_t i = 0; i < w->count; i++) {
        free(w->objs[i].str);
        free(w->objs[i].data);
    }
    free(w->objs);
    for (size_t i = 0; i < w->pairs; i++) free(w->keys[i]);
    free(w->keys);
    free(w->vals);
    free(w);
}

void bplist_begin_dict(bplist_writer *w) { (void)w; }
void bplist_end_dict(bplist_writer *w) { (void)w; }

void bplist_add_string(bplist_writer *w, const char *key, const char *value) {
    add_pair(w, key, add_string_obj(w, value));
}

void bplist_add_int(bplist_writer *w, const char *key, int64_t value) {
    bobj o = {0};
    o.kind = OBJ_INT;
    o.ival = value;
    add_pair(w, key, add_obj(w, o));
}

void bplist_add_bool(bplist_writer *w, const char *key, int value) {
    bobj o = {0};
    o.kind = OBJ_BOOL;
    o.ival = value ? 1 : 0;
    add_pair(w, key, add_obj(w, o));
}

void bplist_add_data(bplist_writer *w, const char *key, const uint8_t *data, size_t len) {
    bobj o = {0};
    o.kind = OBJ_DATA;
    o.data = malloc(len ? len : 1);
    if (len) memcpy(o.data, data, len);
    o.len = len;
    add_pair(w, key, add_obj(w, o));
}

typedef struct {
    uint8_t *p;
    size_t len, cap;
} buf_t;

static void bput(buf_t *b, const void *data, size_t n) {
    if (b->len + n > b->cap) {
        b->cap = b->cap ? b->cap * 2 : 256;
        while (b->cap < b->len + n) b->cap *= 2;
        b->p = realloc(b->p, b->cap);
    }
    memcpy(b->p + b->len, data, n);
    b->len += n;
}

static void bput_u8(buf_t *b, uint8_t v) { bput(b, &v, 1); }

static void put_be(buf_t *b, uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; i--) bput_u8(b, (uint8_t)(v >> (8 * i)));
}

static int int_bytes(int64_t v) {
    if (v >= 0 && v <= 0xFF) return 1;
    if (v >= 0 && v <= 0xFFFF) return 2;
    if (v >= 0 && v <= 0xFFFFFFFFLL) return 4;
    return 8;
}

int bplist_serialize(bplist_writer *w, uint8_t **out, size_t *out_len) {
    /* Build objects: object 0 is the top-level dictionary. */
    buf_t objs = {0};
    size_t total_objs = 1 + w->pairs * 2;
    size_t *offsets = calloc(total_objs, sizeof(size_t));
    if (!offsets) return -1;

    /* dict: 0xD<count> then key refs then value refs */
    offsets[0] = 0;
    if (w->pairs < 15) {
        bput_u8(&objs, (uint8_t)(0xD0 | w->pairs));
    } else {
        bput_u8(&objs, 0xDF);
        bput_u8(&objs, (uint8_t)w->pairs);
    }
    for (size_t i = 0; i < w->pairs; i++) {
        /* key objects are appended after value objects, computed below */
    }

    /* First emit value objects and key strings in a deterministic order:
     * value objects 1..pairs, key objects pairs+1..2*pairs */
    size_t obj_ref_size = 1;
    if (total_objs > 255) obj_ref_size = 2;
    if (total_objs > 65535) obj_ref_size = 4;

    /* Reserve dict object body: refs to keys (pairs) then refs to values (pairs). */
    for (size_t i = 0; i < w->pairs; i++) {
        size_t key_ref = 1 + w->pairs + i;
        put_be(&objs, key_ref, (int)obj_ref_size);
    }
    for (size_t i = 0; i < w->pairs; i++) {
        size_t val_ref = 1 + i;
        put_be(&objs, val_ref, (int)obj_ref_size);
    }

    /* value objects */
    for (size_t i = 0; i < w->pairs; i++) {
        offsets[1 + i] = objs.len;
        bobj *o = &w->objs[w->vals[i]];
        switch (o->kind) {
        case OBJ_STRING:
            if (o->len < 15) {
                bput_u8(&objs, (uint8_t)(0x50 | o->len));
            } else {
                bput_u8(&objs, 0x5F);
                int lb = int_bytes((int64_t)o->len);
                bput_u8(&objs, (uint8_t)(lb == 1 ? 0x10 : lb == 2 ? 0x11 : 0x12));
                put_be(&objs, o->len, lb);
            }
            bput(&objs, o->str, o->len);
            break;
        case OBJ_INT: {
            int bytes = int_bytes(o->ival);
            uint8_t marker = bytes == 1 ? 0x10 : bytes == 2 ? 0x11 : bytes == 4 ? 0x12 : 0x13;
            bput_u8(&objs, marker);
            put_be(&objs, (uint64_t)o->ival, bytes);
            break;
        }
        case OBJ_BOOL:
            bput_u8(&objs, o->ival ? 0x09 : 0x08);
            break;
        case OBJ_DATA:
            if (o->len < 15) {
                bput_u8(&objs, (uint8_t)(0x40 | o->len));
            } else {
                bput_u8(&objs, 0x4F);
                int lb = int_bytes((int64_t)o->len);
                bput_u8(&objs, (uint8_t)(lb == 1 ? 0x10 : lb == 2 ? 0x11 : 0x12));
                put_be(&objs, o->len, lb);
            }
            bput(&objs, o->data, o->len);
            break;
        }
    }
    /* key objects */
    for (size_t i = 0; i < w->pairs; i++) {
        offsets[1 + w->pairs + i] = objs.len;
        const char *k = w->keys[i];
        size_t l = strlen(k);
        if (l < 15) {
            bput_u8(&objs, (uint8_t)(0x50 | l));
        } else {
            bput_u8(&objs, 0x5F);
            int lb = int_bytes((int64_t)l);
            bput_u8(&objs, (uint8_t)(lb == 1 ? 0x10 : lb == 2 ? 0x11 : 0x12));
            put_be(&objs, l, lb);
        }
        bput(&objs, k, l);
    }

    buf_t outb = {0};
    bput(&outb, "bplist00", 8);
    bput(&outb, objs.p, objs.len);
    size_t offset_table_offset = outb.len;
    int off_size = (objs.len + 8) <= 0xFF ? 1 : (objs.len + 8) <= 0xFFFF ? 2 : 4;
    for (size_t i = 0; i < total_objs; i++) put_be(&outb, offsets[i] + 8, off_size);
    /* trailer: 5 unused, sortVersion, offsetIntSize, objectRefSize, numObjects(8), topObject(8), offsetTableOffset(8) */
    uint8_t trailer[32] = {0};
    trailer[5] = 0;
    trailer[6] = (uint8_t)off_size;
    trailer[7] = (uint8_t)obj_ref_size;
    for (int i = 0; i < 8; i++) {
        trailer[8 + i] = (uint8_t)(((uint64_t)total_objs) >> (8 * (7 - i)));
        trailer[16 + i] = 0; /* topObject = 0 */
        trailer[24 + i] = (uint8_t)(((uint64_t)offset_table_offset) >> (8 * (7 - i)));
    }
    bput(&outb, trailer, 32);

    free(objs.p);
    free(offsets);
    *out = outb.p;
    *out_len = outb.len;
    return 0;
}
