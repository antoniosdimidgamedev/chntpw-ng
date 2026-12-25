/* hive.c — Windows registry hive (REGF) parser and safe writer for chntpw-ng.
 *
 * Implements the canonical on-disk layout used by Windows 8/10/11:
 *   - 0x1000-byte header with Sequence1/Sequence2 at 0x04/0x08 and XOR-32
 *     checksum at 0x1FC over bytes 0x000..0x1FB.
 *   - hbin blocks from 0x1000 onward, each containing 8-byte-aligned cells.
 *     Cell size is a signed int32: negative = allocated, positive = free.
 *   - All cell offsets in nk/vk/list records are relative to 0x1000.
 *
 * Writes never resize an existing value cell in place: a new cell (or hbin)
 * is allocated and the vk DataOffset/DataLength are updated instead.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "chntpw_ng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#ifndef MIN
#define MIN(a,b) ((a) < (b) ? (a) : (b))
#endif

/* ---------------- little-endian helpers ---------------- */

uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}
void le32_store(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}
void le16_store(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

const char *value_type_name(uint32_t t) {
    switch (t) {
        case REG_NONE:        return "REG_NONE";
        case REG_SZ:          return "REG_SZ";
        case REG_EXPAND_SZ:   return "REG_EXPAND_SZ";
        case REG_BINARY:      return "REG_BINARY";
        case REG_DWORD:       return "REG_DWORD";
        case REG_MULTI_SZ:    return "REG_MULTI_SZ";
        case REG_QWORD:       return "REG_QWORD";
        default:              return "REG_UNKNOWN";
    }
}

/* ---------------- UTF-16 / ASCII name helpers ---------------- */

static int decode_name(const uint8_t *buf, size_t buf_len, size_t start,
                       size_t byte_len, bool compressed, char *out, size_t out_len)
{
    size_t written = 0;
    if (byte_len > buf_len || start > buf_len - byte_len || out_len == 0) return -1;
    if (compressed) {
        while (written + 1 < out_len && written < byte_len) {
            uint8_t c = buf[start + written];
            if (c == 0) break;
            out[written++] = (c >= 32 && c < 127) ? (char)c : '?';
        }
    } else {
        for (size_t off = 0; off + 1 < byte_len && written + 1 < out_len; off += 2) {
            uint16_t ch = le16(buf + start + off);
            if (ch == 0) break;
            out[written++] = (ch >= 32 && ch < 127) ? (char)ch : '?';
        }
    }
    out[written] = '\0';
    return (int)written;
}

/* ---------------- cell access ---------------- */

/* Resolve a relative cell offset to (data_start, signed_size).
 * Returns 0 on success. */
static int cell_info(hive_t *h, uint32_t rel, uint32_t *data_off, int32_t *size)
{
    if (rel == REGF_NO_CELL) return -1;
    uint64_t off = (uint64_t)HIVE_BASE + rel;
    if (off + 4 > h->buf_len) return -1;
    int32_t s = (int32_t)le32(h->buf + off);
    if (s == 0 || s == INT32_MIN) return -1;
    int32_t abs_s = s < 0 ? -s : s;
    if (abs_s < 4 || off + (uint64_t)abs_s > h->buf_len) return -1;
    if (data_off) *data_off = (uint32_t)(off + 4);
    if (size) *size = s;
    return 0;
}

static uint32_t regf_checksum(const uint8_t *buf)
{
    uint32_t sum = 0;
    for (size_t off = 0; off < REGF_CSUM_OFFSET; off += 4)
        sum ^= le32(buf + off);
    return sum;
}

/* ---------------- hive loading / committing ---------------- */

int hive_load(const char *path, hive_t *h) {
    memset(h, 0, sizeof(*h));
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz <= (long)(HIVE_BASE + 0x28)) { fclose(f); return -1; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    h->buf = (uint8_t *)malloc((size_t)sz);
    if (!h->buf) { fclose(f); return -1; }
    if (fread(h->buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(h->buf); h->buf = NULL; fclose(f); return -1;
    }
    fclose(f);
    h->buf_len = (size_t)sz;

    if (memcmp(h->buf, "regf", 4) != 0) {
        hive_unload(h);
        return -1;
    }
    hive_header_t *hd = &h->header;
    hd->primary_sequence    = le32(h->buf + 0x04);
    hd->secondary_sequence  = le32(h->buf + 0x08);
    hd->last_modification   = le64(h->buf + 0x0C);
    hd->major_version       = le32(h->buf + 0x14);
    hd->minor_version       = le32(h->buf + 0x18);
    hd->hive_type           = le32(h->buf + 0x1C);
    hd->format_version      = le32(h->buf + 0x20);
    hd->root_offset         = le32(h->buf + 0x24);
    hd->hive_bins_data_size = le32(h->buf + 0x28);
    hd->clustering_factor   = le32(h->buf + 0x2C);
    hd->checksum            = le32(h->buf + REGF_CSUM_OFFSET);
    hd->computed_checksum   = regf_checksum(h->buf);
    h->root_offset          = hd->root_offset;
    h->header_clean = (hd->primary_sequence == hd->secondary_sequence) &&
                      (hd->checksum == hd->computed_checksum);
    return 0;
}

void hive_unload(hive_t *h) {
    free(h->buf);
    h->buf = NULL;
    h->buf_len = 0;
}

static int copy_file(const char *src, const char *dst) {
    FILE *fi = fopen(src, "rb");
    if (!fi) return -1;
    FILE *fo = fopen(dst, "wb");
    if (!fo) { fclose(fi); return -1; }
    uint8_t chunk[65536];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), fi)) > 0) {
        if (fwrite(chunk, 1, n, fo) != n) {
            fclose(fi); fclose(fo); return -1;
        }
    }
    fclose(fi);
    if (fclose(fo) != 0) return -1;
    return 0;
}

int hive_commit(hive_t *h, const char *path, bool backup) {
    if (!h->header_clean) {
        fprintf(stderr,
            "Error: hive header is dirty (seq1=%u seq2=%u, checksum 0x%08X vs 0x%08X); "
            "refusing to modify until the hive is clean.\n",
            h->header.primary_sequence, h->header.secondary_sequence,
            h->header.checksum, h->header.computed_checksum);
        return -1;
    }
    if (backup) {
        char bak[4096];
        snprintf(bak, sizeof(bak), "%s.bak", path);
        if (access(bak, F_OK) == 0) {
            fprintf(stderr, "Keeping existing backup %s\n", bak);
        } else if (copy_file(path, bak) != 0) {
            fprintf(stderr, "Warning: could not create backup %s\n", bak);
        }
    }

    /* Increment both sequence numbers on clean hives (they must stay equal). */
    uint32_t seq = h->header.primary_sequence + 1;
    if (seq == 0) seq = 1;
    le32_store(h->buf + 0x04, seq);
    le32_store(h->buf + 0x08, seq);

    /* Update last modification FILETIME. */
    uint64_t ft = ((uint64_t)time(NULL) + 11644473600ULL) * 10000000ULL;
    for (int i = 0; i < 8; i++) h->buf[0x0C + i] = (uint8_t)(ft >> (8 * i));

    /* Recalculate XOR-32 header checksum (BSOD 0xc0000218 otherwise). */
    uint32_t csum = regf_checksum(h->buf);
    le32_store(h->buf + REGF_CSUM_OFFSET, csum);
    h->header.primary_sequence   = seq;
    h->header.secondary_sequence = seq;
    h->header.last_modification  = ft;
    h->header.checksum           = csum;
    h->header.computed_checksum  = csum;

    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s.chntpw-tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) {
        fprintf(stderr, "Error: cannot open %s for writing (is the mount read-only?)\n", tmp);
        return -1;
    }
    bool ok = fwrite(h->buf, 1, h->buf_len, f) == h->buf_len;
    if (fclose(f) != 0) ok = false;
    if (!ok) {
        unlink(tmp);
        fprintf(stderr, "Error: failed writing hive data\n");
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        fprintf(stderr, "Error: cannot replace %s (is the mount read-only?)\n", path);
        return -1;
    }
    return 0;
}

/* ---------------- key parsing ---------------- */

int parse_key(hive_t *h, uint32_t cell_off, reg_key_t *key) {
    uint32_t d;
    int32_t sz;
    if (cell_info(h, cell_off, &d, &sz) != 0) return -1;
    const uint8_t *buf = h->buf;
    if (sz >= 0 || (uint32_t)(-sz) < 0x4C + 2 ||
        buf[d] != 'n' || buf[d + 1] != 'k') return -1;

    memset(key, 0, sizeof(*key));
    key->offset             = cell_off;
    key->flags              = le16(buf + d + 0x02);
    key->last_modification  = le64(buf + d + 0x04);
    key->parent_offset      = le32(buf + d + 0x10);
    key->subkey_count       = le32(buf + d + 0x14);
    key->subkey_list_offset = le32(buf + d + 0x1C);
    key->value_count        = le32(buf + d + 0x24);
    key->value_list_offset  = le32(buf + d + 0x28);
    key->class_offset       = le32(buf + d + 0x30);
    key->class_len          = le16(buf + d + 0x4A);

    uint16_t nlen = le16(buf + d + 0x48);
    size_t avail = (size_t)(-sz) - 4;
    if (nlen > avail - 0x4C) nlen = (uint16_t)(avail - 0x4C);
    if (decode_name(buf, h->buf_len, d + 0x4C, nlen,
                    (key->flags & REGF_FLAG_COMP_NAME) != 0,
                    key->name, sizeof(key->name)) <= 0) {
        snprintf(key->name, sizeof(key->name), "<key@0x%08X>", cell_off);
    }
    return 0;
}

int hive_read_class_name(hive_t *h, uint32_t class_off, uint16_t byte_len,
                         char *out, size_t out_len)
{
    uint32_t d;
    int32_t sz;
    if (cell_info(h, class_off, &d, &sz) != 0) return -1;
    if (sz >= 0 || (uint32_t)(-sz) - 4 < byte_len) return -1;
    return decode_name(h->buf, h->buf_len, d, byte_len, false, out, out_len);
}

/* ---------------- value parsing ---------------- */

static int parse_value(hive_t *h, uint32_t cell_off, reg_value_t *val) {
    uint32_t d;
    int32_t sz;
    if (cell_info(h, cell_off, &d, &sz) != 0) return -1;
    const uint8_t *buf = h->buf;
    if (sz >= 0 || (uint32_t)(-sz) < 0x14 + 2 ||
        buf[d] != 'v' || buf[d + 1] != 'k') return -1;

    memset(val, 0, sizeof(*val));
    val->offset      = cell_off;
    uint16_t nlen    = le16(buf + d + 0x02);
    uint32_t raw_sz  = le32(buf + d + 0x04);
    val->inline_data = (raw_sz & VK_DATA_INLINE) != 0;
    val->data_size   = raw_sz & ~VK_DATA_INLINE;
    val->data_offset = le32(buf + d + 0x08);
    val->type        = le32(buf + d + 0x0C);
    val->flags       = le16(buf + d + 0x10);

    size_t avail = (size_t)(-sz) - 4;
    if (nlen > avail - 0x14) nlen = (uint16_t)(avail - 0x14);
    if (decode_name(buf, h->buf_len, d + 0x14, nlen,
                    (val->flags & VK_FLAG_COMP_NAME) != 0,
                    val->name, sizeof(val->name)) <= 0 && nlen == 0)
        snprintf(val->name, sizeof(val->name), "@");

    const uint8_t *src = NULL;
    uint32_t copy_len = val->data_size;
    if (val->inline_data) {
        src = buf + d + 0x08;
        if (copy_len > 4) copy_len = 4;
    } else {
        uint32_t data_d;
        int32_t data_sz;
        if (cell_info(h, val->data_offset, &data_d, &data_sz) != 0) {
            val->raw_len = 0;
            return 0;
        }
        uint32_t cap = (uint32_t)(-data_sz) - 4;
        src = buf + data_d;
        if (copy_len > cap) copy_len = cap;
    }
    if (copy_len > 0 && src) {
        val->raw = (uint8_t *)malloc(copy_len);
        if (val->raw) {
            memcpy(val->raw, src, copy_len);
            val->raw_len = copy_len;
        }
    }
    return 0;
}

void reg_value_free(reg_value_t *v) {
    free(v->raw);
    v->raw = NULL;
    v->raw_len = 0;
}

int hive_get_value_by_cell(hive_t *h, uint32_t vk_rel, reg_value_t *out) {
    return parse_value(h, vk_rel, out);
}

static int value_list_offsets(hive_t *h, uint32_t list_rel, uint32_t count,
                              uint32_t **out)
{
    uint32_t d;
    int32_t sz;
    if (list_rel == REGF_NO_CELL || count == 0) return -1;
    if (cell_info(h, list_rel, &d, &sz) != 0) return -1;
    uint32_t cap = (uint32_t)(-sz) - 4;
    if (count > cap / 4) count = cap / 4;
    uint32_t *offs = (uint32_t *)malloc(count * sizeof(uint32_t));
    if (!offs) return -1;
    for (uint32_t i = 0; i < count; i++)
        offs[i] = le32(h->buf + d + 4 * i);
    *out = offs;
    return (int)count;
}

int hive_key_values(hive_t *h, reg_key_t *key, reg_value_t **out, size_t *count) {
    *out = NULL; *count = 0;
    uint32_t *offs = NULL;
    int n = value_list_offsets(h, key->value_list_offset, key->value_count, &offs);
    if (n <= 0) return 0;
    reg_value_t *vals = (reg_value_t *)calloc((size_t)n, sizeof(reg_value_t));
    if (!vals) { free(offs); return -1; }
    size_t real = 0;
    for (int i = 0; i < n; i++)
        if (parse_value(h, offs[i], &vals[real]) == 0) real++;
    free(offs);
    *out = vals; *count = real;
    return (int)real;
}

int hive_value_by_name(hive_t *h, reg_key_t *key, const char *name, reg_value_t *out) {
    reg_value_t *vals = NULL; size_t nval = 0;
    hive_key_values(h, key, &vals, &nval);
    for (size_t i = 0; i < nval; i++) {
        if (strcasecmp(vals[i].name, name) == 0) {
            *out = vals[i];
            uint8_t *raw = vals[i].raw;
            memmove(&vals[i], &vals[i + 1], (nval - i - 1) * sizeof(reg_value_t));
            for (size_t j = i; j < nval - 1; j++) vals[j].raw = NULL;
            free(vals);
            out->raw = raw;
            return 0;
        }
    }
    for (size_t i = 0; i < nval; i++) reg_value_free(&vals[i]);
    free(vals);
    return -1;
}

/* ---------------- subkey lists ---------------- */

static int subkey_list_walk(hive_t *h, uint32_t list_rel, uint32_t **out,
                            size_t *cap, size_t *used, int depth)
{
    if (depth > 8) return 0;
    uint32_t d;
    int32_t sz;
    if (cell_info(h, list_rel, &d, &sz) != 0) return -1;
    const uint8_t *buf = h->buf;
    uint16_t sig = le16(buf + d);
    uint16_t cnt = le16(buf + d + 2);
    uint32_t cap_cells = (uint32_t)(-sz) - 4;

    for (uint16_t i = 0; i < cnt; i++) {
        uint32_t child_rel;
        if (sig == CELL_RI) {
            if (4 + 4u * i + 4 > cap_cells) break;
            subkey_list_walk(h, le32(buf + d + 4 + 4u * i), out, cap, used, depth + 1);
            continue;
        }
        size_t step = (sig == CELL_LH || sig == CELL_LF) ? 8 : 4;
        if (4 + step * (size_t)i + 4 > cap_cells) break;
        child_rel = le32(buf + d + 4 + step * (size_t)i);
        if (*used == *cap) {
            *cap = *cap ? *cap * 2 : 16;
            uint32_t *na = (uint32_t *)realloc(*out, *cap * sizeof(uint32_t));
            if (!na) return -1;
            *out = na;
        }
        (*out)[(*used)++] = child_rel;
    }
    return 0;
}

int hive_key_subkeys(hive_t *h, reg_key_t *key, reg_key_t **out, size_t *count) {
    *out = NULL; *count = 0;
    if (key->subkey_count == 0 || key->subkey_list_offset == REGF_NO_CELL) return 0;
    size_t cap = key->subkey_count + 4, used = 0;
    uint32_t *offs = (uint32_t *)malloc(cap * sizeof(uint32_t));
    if (!offs) return -1;
    if (subkey_list_walk(h, key->subkey_list_offset, &offs, &cap, &used, 0) != 0) {
        free(offs); return -1;
    }
    reg_key_t *keys = (reg_key_t *)calloc(used + 1, sizeof(reg_key_t));
    if (!keys) { free(offs); return -1; }
    size_t real = 0;
    for (size_t i = 0; i < used; i++)
        if (parse_key(h, offs[i], &keys[real]) == 0) real++;
    free(offs);
    *out = keys; *count = real;
    return (int)real;
}

reg_key_t hive_root_key(hive_t *h) {
    reg_key_t k;
    if (parse_key(h, h->root_offset, &k) == 0) return k;
    scan_key_t *sk = NULL; size_t nsk = 0;
    if (hive_scan_all_keys(h, &sk, &nsk) == 0 && nsk > 0) {
        reg_key_t rk;
        if (parse_key(h, sk[0].offset, &rk) == 0) { free(sk); return rk; }
        free(sk);
    }
    memset(&k, 0, sizeof(k));
    snprintf(k.name, sizeof(k.name), "<root>");
    k.offset = h->root_offset;
    return k;
}

int hive_find_subkey(hive_t *h, reg_key_t *parent, const char *name, reg_key_t *out) {
    reg_key_t *subs = NULL; size_t nsub = 0;
    hive_key_subkeys(h, parent, &subs, &nsub);
    for (size_t i = 0; i < nsub; i++) {
        if (strcasecmp(subs[i].name, name) == 0) {
            *out = subs[i];
            free(subs);
            return 0;
        }
    }
    free(subs);
    return -1;
}

int hive_find_path(hive_t *h, const char *path, reg_key_t *out) {
    reg_key_t cur = hive_root_key(h);
    char tmp[1024];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    char *save = NULL;
    char *tok = strtok_r(tmp, "\\", &save);
    if (tok && strcasecmp(tok, cur.name) == 0) tok = strtok_r(NULL, "\\", &save);
    while (tok) {
        reg_key_t next;
        if (hive_find_subkey(h, &cur, tok, &next) != 0) return -1;
        cur = next;
        tok = strtok_r(NULL, "\\", &save);
    }
    *out = cur;
    return 0;
}

/* ---------------- hbin/cell scanner & allocator ---------------- */

/* Walk all hbin blocks and the cells inside them. */
static int scan_key_at(hive_t *h, uint32_t rel, scan_key_t *sk) {
    reg_key_t k;
    if (parse_key(h, rel, &k) != 0) return -1;
    memset(sk, 0, sizeof(*sk));
    sk->offset             = k.offset;
    sk->data_offset        = HIVE_BASE + rel + 4;
    sk->parent_offset      = k.parent_offset;
    sk->subkey_count       = k.subkey_count;
    sk->value_count        = k.value_count;
    sk->subkey_list_offset = k.subkey_list_offset;
    sk->value_list_offset  = k.value_list_offset;
    sk->class_offset       = k.class_offset;
    sk->class_len          = k.class_len;
    snprintf(sk->name, sizeof(sk->name), "%s", k.name);
    return 0;
}

int hive_scan_all_keys(hive_t *h, scan_key_t **out, size_t *count) {
    *out = NULL; *count = 0;
    size_t cap = 256, used = 0;
    scan_key_t *arr = (scan_key_t *)malloc(cap * sizeof(scan_key_t));
    if (!arr) return -1;

    uint64_t bins_end = HIVE_BASE + (uint64_t)h->header.hive_bins_data_size;
    if (bins_end > h->buf_len) bins_end = h->buf_len;

    for (uint64_t hoff = HIVE_BASE; hoff + 0x20 <= bins_end; ) {
        if (le32(h->buf + hoff) != CELL_HBIN) break;
        uint32_t hsize = le32(h->buf + hoff + 8);
        if (hsize < 0x20 || (hsize & 0x1F) != 0 || hoff + hsize > bins_end) break;
        for (uint64_t coff = hoff + 0x20; coff + 4 <= hoff + hsize; ) {
            int32_t s = (int32_t)le32(h->buf + coff);
            if (s == 0 || s == INT32_MIN) break;
            int32_t abs_s = s < 0 ? -s : s;
            if (abs_s < 8 || coff + (uint64_t)abs_s > hoff + hsize) break;
            if (s < 0 && abs_s >= 0x50 && h->buf[coff + 4] == 'n' &&
                h->buf[coff + 5] == 'k') {
                if (used == cap) {
                    cap *= 2;
                    scan_key_t *na = (scan_key_t *)realloc(arr, cap * sizeof(scan_key_t));
                    if (!na) { free(arr); return -1; }
                    arr = na;
                }
                if (scan_key_at(h, (uint32_t)(coff - HIVE_BASE), &arr[used]) == 0)
                    used++;
            }
            coff += abs_s;
        }
        hoff += hsize;
    }
    *out = arr; *count = used;
    return 0;
}

int hive_find_path_scanner(hive_t *h, const char *path, reg_key_t *out) {
    scan_key_t *keys = NULL; size_t nk = 0;
    if (hive_scan_all_keys(h, &keys, &nk) != 0 || nk == 0) {
        free(keys); return -1;
    }
    char tmp[1024];
    strncpy(tmp, path, sizeof(tmp) - 1); tmp[sizeof(tmp) - 1] = '\0';
    char *save = NULL;
    char *tok = strtok_r(tmp, "\\", &save);
    reg_key_t root = hive_root_key(h);
    if (tok && strcasecmp(tok, root.name) == 0) tok = strtok_r(NULL, "\\", &save);
    uint32_t cur = root.offset;
    int found = -1;
    while (tok) {
        uint32_t match = REGF_NO_CELL;
        for (size_t i = 0; i < nk; i++) {
            if (keys[i].parent_offset == cur && strcasecmp(keys[i].name, tok) == 0) {
                match = keys[i].offset;
                break;
            }
        }
        if (match == REGF_NO_CELL) break;
        cur = match;
        tok = strtok_r(NULL, "\\", &save);
    }
    if (!tok) found = parse_key(h, cur, out);
    free(keys);
    return found;
}

/* Return true if any vk cell (except skip_vk) points its data at rel. */
static bool cell_is_referenced(hive_t *h, uint32_t rel, uint32_t skip_vk) {
    uint64_t bins_end = HIVE_BASE + (uint64_t)h->header.hive_bins_data_size;
    if (bins_end > h->buf_len) bins_end = h->buf_len;
    for (uint64_t hoff = HIVE_BASE; hoff + 0x20 <= bins_end; ) {
        if (le32(h->buf + hoff) != CELL_HBIN) break;
        uint32_t hsize = le32(h->buf + hoff + 8);
        if (hsize < 0x20 || hoff + hsize > bins_end) break;
        for (uint64_t coff = hoff + 0x20; coff + 4 <= hoff + hsize; ) {
            int32_t s = (int32_t)le32(h->buf + coff);
            if (s == 0 || s == INT32_MIN) break;
            int32_t abs_s = s < 0 ? -s : s;
            if (abs_s < 8 || coff + (uint64_t)abs_s > hoff + hsize) break;
            if (s < 0 && abs_s >= 0x18 && h->buf[coff + 4] == 'v' &&
                h->buf[coff + 5] == 'k') {
                uint32_t d = le32(h->buf + coff + 4 + 8);
                uint32_t raw_sz = le32(h->buf + coff + 4 + 4);
                if (!(raw_sz & VK_DATA_INLINE) && d == rel &&
                    (uint32_t)(coff - HIVE_BASE) != skip_vk) return true;
            }
            coff += abs_s;
        }
        hoff += hsize;
    }
    return false;
}

/* Allocate an 8-byte-aligned cell of at least need bytes (cell data capacity).
 * Returns relative cell offset or REGF_NO_CELL on failure. */
static uint32_t alloc_cell(hive_t *h, size_t need) {
    uint32_t need_cell = (uint32_t)((need + 4 + 7) & ~(size_t)7);
    if (need_cell < 8) need_cell = 8;
    uint64_t bins_end = HIVE_BASE + (uint64_t)h->header.hive_bins_data_size;
    if (bins_end > h->buf_len) bins_end = h->buf_len;

    for (int pass = 0; pass < 2; pass++) {
        for (uint64_t hoff = HIVE_BASE; hoff + 0x20 <= bins_end; ) {
            if (le32(h->buf + hoff) != CELL_HBIN) break;
            uint32_t hsize = le32(h->buf + hoff + 8);
            if (hsize < 0x20 || (hsize & 0x1F) != 0 || hoff + hsize > bins_end) break;
            for (uint64_t coff = hoff + 0x20; coff + 4 <= hoff + hsize; ) {
                int32_t s = (int32_t)le32(h->buf + coff);
                if (s == 0 || s == INT32_MIN) break;
                int32_t abs_s = s < 0 ? -s : s;
                if (abs_s < 8 || coff + (uint64_t)abs_s > hoff + hsize) break;
                if (s > 0 && (uint32_t)s >= need_cell) {
                    uint32_t alloc = (uint32_t)s >= need_cell + 8 ? need_cell : (uint32_t)s;
                    le32_store(h->buf + coff, -(int32_t)alloc);
                    if (alloc < (uint32_t)s)
                        le32_store(h->buf + coff + alloc, s - (int32_t)alloc);
                    memset(h->buf + coff + 4, 0, alloc - 4);
                    return (uint32_t)(coff - HIVE_BASE);
                }
                coff += abs_s;
            }
            hoff += hsize;
        }
        if (pass == 0) {
            /* Append a new hbin block (multiple of 0x1000 bytes). */
            uint32_t new_hbin = (uint32_t)((need_cell + 0x20 + 0xFFF) & ~(size_t)0xFFF);
            uint64_t new_off = bins_end;
            uint64_t new_end = new_off + new_hbin;
            if (new_end > h->buf_len) {
                uint8_t *nb = (uint8_t *)realloc(h->buf, new_end);
                if (!nb) return REGF_NO_CELL;
                h->buf = nb;
                memset(h->buf + h->buf_len, 0, new_end - h->buf_len);
                h->buf_len = new_end;
            }
            uint32_t rel = (uint32_t)(new_off - HIVE_BASE);
            le32_store(h->buf + new_off, CELL_HBIN);
            le32_store(h->buf + new_off + 4, rel);
            le32_store(h->buf + new_off + 8, new_hbin);
            le16_store(h->buf + new_off + 0x0C, 0);
            uint64_t ft = ((uint64_t)time(NULL) + 11644473600ULL) * 10000000ULL;
            for (int i = 0; i < 8; i++) h->buf[new_off + 0x10 + i] = (uint8_t)(ft >> (8 * i));
            int32_t free_sz = (int32_t)(new_hbin - 0x20);
            le32_store(h->buf + new_off + 0x20, free_sz);
            memset(h->buf + new_off + 0x24, 0, free_sz - 4);
            uint32_t new_bins_size = (uint32_t)(new_end - HIVE_BASE);
            le32_store(h->buf + 0x28, new_bins_size);
            h->header.hive_bins_data_size = new_bins_size;
            bins_end = new_end;
        }
    }
    return REGF_NO_CELL;
}

/* Write a value's data, allocating a new data cell when it does not fit. */
int hive_write_value_by_cell(hive_t *h, uint32_t vk_rel,
                             const uint8_t *data, size_t len)
{
    uint32_t vk_d;
    int32_t vk_sz;
    if (cell_info(h, vk_rel, &vk_d, &vk_sz) != 0) return -1;
    if (vk_sz >= 0 || h->buf[vk_d] != 'v' || h->buf[vk_d + 1] != 'k' ||
        len > 0x7FFFFFFFu) return -1;

    uint32_t raw_sz = le32(h->buf + vk_d + 4);
    bool inline_old = (raw_sz & VK_DATA_INLINE) != 0;
    uint32_t data_rel = le32(h->buf + vk_d + 8);
    uint32_t cap = 0;
    uint32_t data_d = 0;
    if (!inline_old && cell_info(h, data_rel, &data_d, &vk_sz) == 0 && vk_sz < 0)
        cap = (uint32_t)(-vk_sz) - 4;

    /* Inline (resident) data: up to 4 bytes stored in vk+8. */
    if (len <= 4 && (inline_old || cap == 0)) {
        uint8_t inline_bytes[4] = {0, 0, 0, 0};
        if (len > 0) memcpy(inline_bytes, data, len);
        le32_store(h->buf + vk_d + 8, le32(inline_bytes));
        le32_store(h->buf + vk_d + 4, VK_DATA_INLINE | (uint32_t)len);
        return 0;
    }

    if (len <= cap && !cell_is_referenced(h, data_rel, vk_rel)) {
        /* Existing cell has room and is not shared; update in place. */
        memcpy(h->buf + data_d, data, len);
        if (len < cap) memset(h->buf + data_d + len, 0, cap - len);
        le32_store(h->buf + vk_d + 4, (uint32_t)len);
        return 0;
    }

    /* Grow: never overwrite in place; allocate a new cell and re-point vk. */
    uint32_t new_rel = alloc_cell(h, len);
    if (new_rel == REGF_NO_CELL) return -1;
    uint32_t new_d;
    int32_t new_sz;
    if (cell_info(h, new_rel, &new_d, &new_sz) != 0) return -1;
    memcpy(h->buf + new_d, data, len);
    le32_store(h->buf + vk_d + 8, new_rel);
    le32_store(h->buf + vk_d + 4, (uint32_t)len);

    /* Release the old data cell if nothing else references it. */
    if (!inline_old && cap >= 4 && !cell_is_referenced(h, data_rel, vk_rel)) {
        uint32_t old_off = HIVE_BASE + data_rel;
        le32_store(h->buf + old_off, (int32_t)(cap + 4));
    }
    return 0;
}
