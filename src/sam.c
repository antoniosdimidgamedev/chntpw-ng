/* sam.c — SAM hive enumeration and Win8/10/11-safe offline password reset.
 *
 * Uses canonical REGF traversal (nk/lk/vk lists) to find
 *   \SAM\Domains\Account\Users\Names\<name>  (@ = RID)
 *   \SAM\Domains\Account\Users\<RID>        (F = account state, V = descriptors)
 * and the SYSTEM hive's LSA class names plus SAM\Domains\Account\F to derive
 * the hashed boot key.  Win10 v1607+ AES-128-CBC SAM_HASH_AES (revision 2)
 * and legacy RC4/DES SAM_HASH (revision 1) are both supported.
 *
 * All writes go through hive_commit(): sequence numbers are incremented,
 * the XOR-32 header checksum is recalculated, and a .bak copy is made.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "chntpw_ng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifndef MIN
#define MIN(a,b) ((a) < (b) ? (a) : (b))
#endif

static const char *AQWERTY = "!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%";
static const char *ANUM    = "0123456789012345678901234567890123456789";
static const char *NTPASSWORD = "NTPASSWORD";
static const char *LMPASSWORD = "LMPASSWORD";
static const uint8_t BOOTKEY_PERM[16] = {
    8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7
};
static const uint8_t EMPTY_LM[16] = {
    0xaa,0xd3,0xb4,0x35,0xb5,0x14,0x04,0xee,
    0xaa,0xd3,0xb4,0x35,0xb5,0x14,0x04,0xee
};

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void decode_utf16_field(const uint8_t *v, size_t vlen,
                               size_t off_field, size_t len_field,
                               char *out, size_t out_len)
{
    out[0] = '\0';
    if (off_field + 8 > vlen) return;
    uint32_t rel = le32(v + off_field);
    uint32_t bytelen = le32(v + len_field);
    size_t start = V_DATA_BASE + (size_t)rel;
    if (bytelen > vlen || start > vlen - bytelen) return;
    size_t w = 0;
    for (size_t i = 0; i + 1 < bytelen && w + 1 < out_len; i += 2) {
        uint16_t ch = le16(v + start + i);
        if (ch == 0) break;
        out[w++] = (ch >= 32 && ch < 127) ? (char)ch : '?';
    }
    out[w] = '\0';
}

static uint16_t account_lockout_threshold(hive_t *h) {
    reg_key_t acc;
    if (hive_find_path(h, "\\SAM\\Domains\\Account", &acc) != 0) return 0;
    reg_value_t fv;
    if (hive_value_by_name(h, &acc, "F", &fv) != 0) return 0;
    uint16_t limit = (fv.raw && fv.raw_len > ACCOUNT_F_LOCKOUT + 2)
                     ? le16(fv.raw + ACCOUNT_F_LOCKOUT) : 0;
    reg_value_free(&fv);
    return limit;
}

int sam_enumerate(hive_t *h, sam_user_t **out, size_t *count) {
    *out = NULL; *count = 0;

    reg_key_t names_key;
    if (hive_find_path(h, "\\SAM\\Domains\\Account\\Users\\Names", &names_key) != 0)
        return 0;
    reg_key_t *name_keys = NULL; size_t n_names = 0;
    if (hive_key_subkeys(h, &names_key, &name_keys, &n_names) < 0 || n_names == 0) {
        free(name_keys);
        return 0;
    }

    uint16_t locklimit = account_lockout_threshold(h);
    size_t cap = n_names + 4, used = 0;
    sam_user_t *arr = (sam_user_t *)calloc(cap, sizeof(sam_user_t));
    if (!arr) { free(name_keys); return -1; }

    for (size_t i = 0; i < n_names; i++) {
        reg_value_t rv;
        if (hive_value_by_name(h, &name_keys[i], "@", &rv) != 0) continue;
        /* SAM special case: Names\<user>\@ stores its RID in the vk type
         * field when len_data == 0x80000000 (upstream chntpw TPF_VK_SHORT). */
        uint32_t rid = (rv.raw_len >= 4) ? le32(rv.raw) :
                       (rv.inline_data && rv.data_size == 0 ? rv.type : 0);
        reg_value_free(&rv);
        if (rid == 0) continue;

        char path[256];
        snprintf(path, sizeof(path), "\\SAM\\Domains\\Account\\Users\\%08X", rid);
        reg_key_t uk;
        if (hive_find_path(h, path, &uk) != 0) continue;

        reg_value_t fv, vv;
        if (hive_value_by_name(h, &uk, "F", &fv) != 0) continue;
        if (hive_value_by_name(h, &uk, "V", &vv) != 0) {
            reg_value_free(&fv); continue;
        }
        if (!fv.raw || fv.raw_len < F_BADPW_OFFSET + 2 ||
            !vv.raw || vv.raw_len < V_DATA_BASE) {
            reg_value_free(&fv); reg_value_free(&vv); continue;
        }

        sam_user_t *u = &arr[used++];
        memset(u, 0, sizeof(*u));
        snprintf(u->username, sizeof(u->username), "%s", name_keys[i].name);
        u->rid             = rid;
        u->key_offset      = uk.offset;
        u->name_offset     = name_keys[i].offset;
        u->f_value_offset  = fv.offset;
        u->v_value_offset  = vv.offset;
        u->fblock_len      = MIN(fv.raw_len, sizeof(u->fblock));
        memcpy(u->fblock, fv.raw, u->fblock_len);
        u->vblock_len      = vv.raw_len;
        u->vblock          = (uint8_t *)malloc(u->vblock_len);
        if (!u->vblock) {
            reg_value_free(&fv); reg_value_free(&vv);
            used--; continue;
        }
        memcpy(u->vblock, vv.raw, u->vblock_len);

        u->account_control     = le16(fv.raw + F_ACB_OFFSET);
        u->bad_password_count  = le16(fv.raw + F_BADPW_OFFSET);
        u->logins              = (fv.raw_len > F_LOGINS_OFFSET + 2)
                                 ? le16(fv.raw + F_LOGINS_OFFSET) : 0;
        u->is_disabled = (u->account_control & ACB_DISABLED) != 0;
        u->is_locked   = (u->account_control & ACB_AUTOLOCK) != 0 ||
                         (locklimit > 0 && u->bad_password_count >= locklimit);

        decode_utf16_field(u->vblock, u->vblock_len, V_FULLNAME_DESC,
                           V_FULLNAME_DESC + 4, u->full_name, sizeof(u->full_name));
        decode_utf16_field(u->vblock, u->vblock_len, V_COMMENT_DESC,
                           V_COMMENT_DESC + 4, u->comment, sizeof(u->comment));

        uint32_t nt_off = le32(u->vblock + V_NT_DESC);
        uint32_t nt_len = le32(u->vblock + V_NT_DESC + 4);
        uint32_t lm_off = le32(u->vblock + V_LM_DESC);
        uint32_t lm_len = le32(u->vblock + V_LM_DESC + 4);
        u->has_password = (nt_len >= 20) || (lm_len >= 20);
        if (nt_len > 8 && V_DATA_BASE + (size_t)nt_off + 2 < u->vblock_len)
            u->nt_revision = u->vblock[V_DATA_BASE + nt_off + 2];
        if (lm_len > 8 && V_DATA_BASE + (size_t)lm_off + 2 < u->vblock_len)
            u->lm_revision = u->vblock[V_DATA_BASE + lm_off + 2];

        reg_value_free(&fv);
        reg_value_free(&vv);
    }

    free(name_keys);
    *out = arr; *count = used;
    return (int)used;
}

void sam_free(sam_user_t *users, size_t count) {
    if (!users) return;
    for (size_t i = 0; i < count; i++) free(users[i].vblock);
    free(users);
}

/* ---------------- boot key / hashed boot key ---------------- */

int sam_bootkey_from_system(const char *system_path, uint8_t bootkey[16]) {
    hive_t sys;
    if (hive_load(system_path, &sys) != 0) {
        fprintf(stderr, "Error: cannot load SYSTEM hive '%s'\n", system_path);
        return -1;
    }
    uint32_t current = 1;
    reg_key_t sel;
    if (hive_find_path(&sys, "\\Select", &sel) == 0) {
        reg_value_t cv;
        if (hive_value_by_name(&sys, &sel, "Current", &cv) == 0) {
            if (cv.raw_len >= 4) current = le32(cv.raw);
            reg_value_free(&cv);
        }
    }
    char lsa_path[256];
    snprintf(lsa_path, sizeof(lsa_path), "\\ControlSet%03u\\Control\\Lsa", current);
    reg_key_t lsa;
    if (hive_find_path(&sys, lsa_path, &lsa) != 0) {
        fprintf(stderr, "Error: cannot find %s in SYSTEM hive\n", lsa_path);
        hive_unload(&sys);
        return -1;
    }
    static const char *lsa_keys[4] = { "JD", "Skew1", "GBG", "Data" };
    char hexstr[64] = {0};
    size_t hpos = 0;
    for (int i = 0; i < 4; i++) {
        reg_key_t k;
        char cls[128];
        if (hive_find_subkey(&sys, &lsa, lsa_keys[i], &k) != 0 ||
            hive_read_class_name(&sys, k.class_offset, k.class_len,
                                 cls, sizeof(cls)) < 0) {
            fprintf(stderr, "Error: cannot read LSA class name %s\n", lsa_keys[i]);
            hive_unload(&sys);
            return -1;
        }
        for (size_t j = 0; cls[j] && hpos + 1 < sizeof(hexstr); j++) {
            if (hex_val(cls[j]) >= 0) hexstr[hpos++] = cls[j];
        }
    }
    hive_unload(&sys);
    if (hpos != 32) {
        fprintf(stderr, "Error: scrambled boot key has %zu hex digits (expected 32)\n", hpos);
        return -1;
    }
    uint8_t scrambled[16];
    for (int i = 0; i < 16; i++) {
        int hi = hex_val(hexstr[2 * i]), lo = hex_val(hexstr[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        scrambled[i] = (uint8_t)((hi << 4) | lo);
    }
    for (int i = 0; i < 16; i++) bootkey[i] = scrambled[BOOTKEY_PERM[i]];
    return 0;
}

int sam_hbootkey(hive_t *h, const uint8_t bootkey[16], uint8_t hbootkey[16]) {
    reg_key_t acc;
    if (hive_find_path(h, "\\SAM\\Domains\\Account", &acc) != 0) return -1;
    reg_value_t fv;
    if (hive_value_by_name(h, &acc, "F", &fv) != 0) return -1;
    if (!fv.raw || fv.raw_len < 0xA8) {
        reg_value_free(&fv); return -1;
    }
    const uint8_t *F = fv.raw;
    uint8_t rev = F[0];
    int ok = -1;
    if (rev == 2 && fv.raw_len >= 0xA0) {
        /* Legacy RC4-hashed boot key (Vista / Win7 / pre-1607 Win10). */
        uint8_t md5in[128], digest[16];
        size_t p = 0;
        memcpy(md5in + p, F + 0x70, 16); p += 16;
        memcpy(md5in + p, AQWERTY, strlen(AQWERTY) + 1); p += strlen(AQWERTY) + 1;
        memcpy(md5in + p, bootkey, 16); p += 16;
        memcpy(md5in + p, ANUM, strlen(ANUM) + 1); p += strlen(ANUM) + 1;
        md5(md5in, p, digest);
        rc4(digest, 16, F + 0x80, 32, hbootkey);
        ok = 0;
    } else if (rev == 3 && fv.raw_len >= 0xA8) {
        /* Win10 v1607+ AES-encrypted hashed boot key. */
        uint8_t plain[32];
        aes128_cbc(bootkey, F + 0x78, F + 0x88, 32, plain, false);
        memcpy(hbootkey, plain, 16);
        ok = 0;
    } else {
        fprintf(stderr, "Error: unsupported SAM Account\\F key revision %u\n", rev);
    }
    reg_value_free(&fv);
    return ok;
}

/* Build the encrypted SAM_HASH (rev 1) or SAM_HASH_AES (rev 2) blob. */
static size_t build_sam_hash(uint8_t revision, const uint8_t hbootkey[16],
                             uint32_t rid, const uint8_t hash16[16],
                             bool is_nt, uint8_t out[64])
{
    uint8_t k1[8], k2[8], obf[16];
    sid_to_des_keys(rid, k1, k2);
    des_ecb(k1, hash16, obf, true);
    des_ecb(k2, hash16 + 8, obf + 8, true);

    memset(out, 0, 64);
    if (revision == 1) {
        uint8_t rc4key[16], rkbuf[64];
        size_t p = 0;
        memcpy(rkbuf + p, hbootkey, 16); p += 16;
        rkbuf[p++] = (uint8_t)(rid & 0xFF);
        rkbuf[p++] = (uint8_t)((rid >> 8) & 0xFF);
        rkbuf[p++] = (uint8_t)((rid >> 16) & 0xFF);
        rkbuf[p++] = (uint8_t)((rid >> 24) & 0xFF);
        const char *tag = is_nt ? NTPASSWORD : LMPASSWORD;
        memcpy(rkbuf + p, tag, strlen(tag) + 1); p += strlen(tag) + 1;
        md5(rkbuf, p, rc4key);
        le16_store(out, 0);         /* PEKID */
        le16_store(out + 2, 1);     /* Revision 1 */
        rc4(rc4key, 16, obf, 16, out + 4);
        return 20;
    }
    /* Revision 2: SAM_HASH_AES */
    uint8_t salt[16], plain[32];
    for (int i = 0; i < 16; i++) salt[i] = (uint8_t)(0xA5 ^ (rid >> (i % 4) * 8) ^ (i * 17 + 3));
    memcpy(plain, obf, 16);
    memset(plain + 16, 0x10, 16);   /* PKCS#7 padding of a 16-byte block */
    le16_store(out, 2);             /* PEKID */
    le16_store(out + 2, 2);         /* Revision 2 */
    le32_store(out + 4, 0x10);      /* DataOffset = 0x10 */
    memcpy(out + 8, salt, 16);      /* AES IV */
    aes128_cbc(hbootkey, salt, plain, 32, out + 24, true);
    return 56;
}

static void default_system_path(const char *hive_path, char *out, size_t out_len) {
    const char *slash = strrchr(hive_path, '/');
    if (slash)
        snprintf(out, out_len, "%.*s/SYSTEM", (int)(slash - hive_path), hive_path);
    else
        snprintf(out, out_len, "SYSTEM");
}

static uint8_t sam_account_f_revision(hive_t *h) {
    reg_key_t acc;
    if (hive_find_path(h, "\\SAM\\Domains\\Account", &acc) != 0) return 0;
    reg_value_t fv;
    if (hive_value_by_name(h, &acc, "F", &fv) != 0) return 0;
    uint8_t rev = fv.raw_len > 0 ? fv.raw[0] : 0;
    reg_value_free(&fv);
    return rev;
}

/* ---------------- password reset ---------------- */

int sam_reset_password(sam_user_t *u, hive_t *h, const char *hive_path,
                       const char *system_path, const char *password,
                       bool clear_lockout, bool clear_disable,
                       bool write, bool backup, char *msg, size_t msg_len)
{
    char sysbuf[4096];
    if (!system_path || !*system_path) {
        default_system_path(hive_path, sysbuf, sizeof(sysbuf));
        system_path = sysbuf;
    }

    uint8_t bootkey[16], hbootkey[16];
    bool have_key = false;
    if (sam_bootkey_from_system(system_path, bootkey) == 0 &&
        sam_hbootkey(h, bootkey, hbootkey) == 0)
        have_key = true;

    uint8_t rev = u->nt_revision;
    if (rev != 1 && rev != 2)
        rev = (sam_account_f_revision(h) == 3) ? 2 : 1;

    uint8_t nt16[16], lm16[16];
    ntlm_hash(password ? password : "", nt16);
    if (password && strlen(password) <= 14)
        lm_hash(password, lm16);
    else
        memcpy(lm16, EMPTY_LM, 16);

    uint8_t ntblob[64];
    size_t ntblob_len = build_sam_hash(rev, have_key ? hbootkey : nt16,
                                       u->rid, nt16, true, ntblob);
    /* For dry-run without the boot key, build_sam_hash uses nt16 as a stand-in
     * key only to determine blob size; no plaintext is reported. */

    uint16_t old_ac = u->account_control;
    uint16_t new_ac = old_ac;
    if (clear_disable) new_ac &= (uint16_t)~ACB_DISABLED;
    if (clear_lockout) new_ac &= (uint16_t)~ACB_AUTOLOCK;

    char plan[768] = {0};
    snprintf(plan, sizeof(plan),
             "NT hash (%s rev %u) set for %s; LM hash cleared; ",
             rev == 2 ? "AES-128-CBC" : "RC4/DES", rev,
             (password && *password) ? "supplied password" : "blank password");
    if (new_ac != old_ac)
        snprintf(plan + strlen(plan), sizeof(plan) - strlen(plan),
                 "ACB 0x%04X -> 0x%04X; ", old_ac, new_ac);
    if (u->bad_password_count)
        snprintf(plan + strlen(plan), sizeof(plan) - strlen(plan),
                 "BadPasswordCount %u -> 0; ", u->bad_password_count);

    if (!write) {
        snprintf(msg, msg_len, "DRY-RUN (no changes made): %s%s", plan,
                 have_key ? "" : "[SYSTEM boot key unavailable; required for --write]");
        return 1;
    }
    if (!have_key) {
        snprintf(msg, msg_len,
                 "Error: cannot derive boot key from SYSTEM hive '%s'; "
                 "pass --system <path-to-SYSTEM> for Win11-safe writes", system_path);
        return -1;
    }

    /* Recompute real ciphertext with the correct hashed boot key. */
    ntblob_len = build_sam_hash(rev, hbootkey, u->rid, nt16, true, ntblob);

    reg_value_t fv, vv;
    if (hive_get_value_by_cell(h, u->f_value_offset, &fv) != 0 ||
        hive_get_value_by_cell(h, u->v_value_offset, &vv) != 0) {
        reg_value_free(&fv); reg_value_free(&vv);
        snprintf(msg, msg_len, "Error: could not read F/V value cells from hive");
        return -1;
    }
    if (fv.inline_data || vv.inline_data || !fv.raw || !vv.raw ||
        fv.raw_len < F_BADPW_OFFSET + 2 || vv.raw_len < V_DATA_BASE) {
        reg_value_free(&fv); reg_value_free(&vv);
        snprintf(msg, msg_len, "Error: malformed F/V value cells");
        return -1;
    }

    uint8_t *vbuf = (uint8_t *)calloc(1, vv.raw_len + V_DATA_BASE +
                                      ntblob_len + 64);
    uint8_t *fbuf = (uint8_t *)malloc(fv.raw_len);
    if (!vbuf || !fbuf) {
        free(vbuf); free(fbuf);
        reg_value_free(&fv); reg_value_free(&vv);
        snprintf(msg, msg_len, "Error: out of memory");
        return -1;
    }
    memcpy(vbuf, vv.raw, vv.raw_len);
    memcpy(fbuf, fv.raw, fv.raw_len);

    uint32_t nt_off = le32(vbuf + V_NT_DESC);
    uint32_t nt_len = le32(vbuf + V_NT_DESC + 4);
    uint32_t lm_off = le32(vbuf + V_LM_DESC);
    uint32_t lm_len = le32(vbuf + V_LM_DESC + 4);
    size_t vlen = vv.raw_len;

    /* Clear the old LM hash bytes and descriptor length. */
    if (lm_len > 0 && V_DATA_BASE + (size_t)lm_off + lm_len <= vlen)
        memset(vbuf + V_DATA_BASE + lm_off, 0, lm_len);
    le32_store(vbuf + V_LM_DESC + 4, 0);

    if (ntblob_len > nt_len) {
        /* Append a new NT descriptor at the end of V so that all existing
         * descriptor offsets stay valid; update V's descriptor table. */
        /* Descriptor offsets are relative to V+0xCC; append just past the
         * existing data area so no uninitialized gap is introduced. */
        uint32_t data_len = (uint32_t)(vlen > V_DATA_BASE ? vlen - V_DATA_BASE : 0);
        uint32_t new_off = (data_len + 3) & ~(uint32_t)3;
        size_t new_vlen = V_DATA_BASE + (size_t)new_off + ntblob_len;
        memcpy(vbuf + V_DATA_BASE + new_off, ntblob, ntblob_len);
        le32_store(vbuf + V_NT_DESC, new_off);
        le32_store(vbuf + V_NT_DESC + 4, (uint32_t)ntblob_len);
        vlen = new_vlen;
    } else {
        size_t dst = V_DATA_BASE + nt_off;
        if (dst + nt_len > vlen) {
            free(vbuf); free(fbuf);
            reg_value_free(&fv); reg_value_free(&vv);
            snprintf(msg, msg_len, "Error: V NT descriptor out of range");
            return -1;
        }
        memcpy(vbuf + dst, ntblob, ntblob_len);
        memset(vbuf + dst + ntblob_len, 0, nt_len - ntblob_len);
        le32_store(vbuf + V_NT_DESC + 4, (uint32_t)ntblob_len);
    }

    le16_store(fbuf + F_ACB_OFFSET, new_ac);
    le16_store(fbuf + F_BADPW_OFFSET, 0);

    int rc = hive_write_value_by_cell(h, vv.offset, vbuf, vlen);
    if (rc == 0) rc = hive_write_value_by_cell(h, fv.offset, fbuf, fv.raw_len);
    if (rc == 0) rc = hive_commit(h, hive_path, backup);

    free(vbuf); free(fbuf);
    reg_value_free(&fv); reg_value_free(&vv);

    if (rc != 0) {
        snprintf(msg, msg_len, "Error: failed to write hive (see stderr)");
        return -1;
    }
    snprintf(msg, msg_len, "Password reset applied: %s", plan);
    return 0;
}

/* ---------------- unlock ---------------- */

int sam_unlock(sam_user_t *u, hive_t *h, const char *hive_path,
               bool write, bool backup, char *msg, size_t msg_len)
{
    uint16_t new_ac = u->account_control & (uint16_t)~(ACB_DISABLED | ACB_AUTOLOCK);
    bool changed = (new_ac != u->account_control) || (u->bad_password_count != 0);
    if (!changed) {
        snprintf(msg, msg_len, "Account already unlocked");
        return 0;
    }
    if (!write) {
        snprintf(msg, msg_len,
                 "DRY-RUN: ACB 0x%04X -> 0x%04X; BadPasswordCount %u -> 0",
                 u->account_control, new_ac, u->bad_password_count);
        return 1;
    }

    reg_value_t fv;
    if (hive_get_value_by_cell(h, u->f_value_offset, &fv) != 0 ||
        !fv.raw || fv.raw_len < F_BADPW_OFFSET + 2) {
        reg_value_free(&fv);
        snprintf(msg, msg_len, "Error: could not read F value cell");
        return -1;
    }
    uint8_t *fbuf = (uint8_t *)malloc(fv.raw_len);
    if (!fbuf) { reg_value_free(&fv); snprintf(msg, msg_len, "Error: out of memory"); return -1; }
    memcpy(fbuf, fv.raw, fv.raw_len);
    le16_store(fbuf + F_ACB_OFFSET, new_ac);
    le16_store(fbuf + F_BADPW_OFFSET, 0);

    int rc = hive_write_value_by_cell(h, fv.offset, fbuf, fv.raw_len);
    if (rc == 0) rc = hive_commit(h, hive_path, backup);
    free(fbuf);
    reg_value_free(&fv);
    if (rc != 0) {
        snprintf(msg, msg_len, "Error: failed to write hive (see stderr)");
        return -1;
    }
    snprintf(msg, msg_len,
             "Account unlocked: ACB 0x%04X -> 0x%04X, BadPasswordCount reset",
             u->account_control, new_ac);
    return 0;
}

/* ---------------- formatting ---------------- */

static const char *acb_text(uint16_t ac, char *out, size_t out_len) {
    out[0] = '\0';
    static const struct { uint16_t bit; const char *name; } flags[] = {
        { ACB_DISABLED,  "DISABLED" },
        { ACB_HOMDIRREQ, "HOMEDIR_REQ" },
        { ACB_PWNOTREQ,  "PWD_NOT_REQD" },
        { ACB_TEMPDUP,   "TEMP_DUP" },
        { ACB_NORMAL,    "NORMAL" },
        { ACB_MNS,       "MNS" },
        { ACB_DOMTRUST,  "DOM_TRUST" },
        { ACB_WSTRUST,   "WKS_TRUST" },
        { ACB_SVRTRUST,  "SVR_TRUST" },
        { ACB_PWNOEXP,   "PWD_NOEXP" },
        { ACB_AUTOLOCK,  "AUTO_LOCK" }
    };
    for (size_t i = 0; i < sizeof(flags)/sizeof(flags[0]); i++) {
        if (ac & flags[i].bit) {
            if (out[0]) strncat(out, " ", out_len - strlen(out) - 1);
            strncat(out, flags[i].name, out_len - strlen(out) - 1);
        }
    }
    if (!out[0]) snprintf(out, out_len, "0x%04X", ac);
    return out;
}

void sam_format_table(sam_user_t *users, size_t count, char *buf, size_t buf_len) {
    size_t pos = 0;
    pos += snprintf(buf + pos, buf_len - pos,
        "%-10s %-28s %-9s %-8s %-6s %-10s %s\n",
        "RID", "Username", "Disabled", "Locked", "HasPW", "ACB", "Full name");
    pos += snprintf(buf + pos, buf_len - pos, "%s\n",
        "----------------------------------------------------------------------------------------------------");
    for (size_t i = 0; i < count && pos < buf_len; i++) {
        sam_user_t *u = &users[i];
        pos += snprintf(buf + pos, buf_len - pos,
            "0x%08X  %-28s %-9s %-8s %-6s 0x%04X    %s\n",
            u->rid, u->username,
            u->is_disabled ? "true" : "false",
            u->is_locked ? "true" : "false",
            u->has_password ? "yes" : "no",
            u->account_control, u->full_name);
    }
    if (pos < buf_len)
        pos += snprintf(buf + pos, buf_len - pos, "\n%zu user(s) found\n", count);
}

void sam_format_detail(sam_user_t *u, char *buf, size_t buf_len) {
    char ac_txt[256];
    const char *nt_kind = u->nt_revision == 2 ? "AES-128-CBC (rev 2)" :
                          u->nt_revision == 1 ? "RC4/DES (rev 1)" : "none";
    snprintf(buf, buf_len,
        "Username        : %s\n"
        "RID             : %u (0x%08X)\n"
        "Key offset      : 0x%08X (rel)\n"
        "F / V vk offset : 0x%08X / 0x%08X (rel)\n"
        "Full name       : %s\n"
        "Comment         : %s\n"
        "Disabled        : %s\n"
        "Locked          : %s\n"
        "Has password    : %s\n"
        "Acct ctrl (ACB) : 0x%04X (%s)\n"
        "BadPasswordCount: %u\n"
        "Logon count     : %u\n"
        "NT hash format  : %s\n",
        u->username, u->rid, u->rid,
        u->key_offset, u->f_value_offset, u->v_value_offset,
        u->full_name[0] ? u->full_name : "(empty)",
        u->comment[0] ? u->comment : "(empty)",
        u->is_disabled ? "true" : "false",
        u->is_locked ? "true" : "false",
        u->has_password ? "true" : "false",
        u->account_control, acb_text(u->account_control, ac_txt, sizeof(ac_txt)),
        u->bad_password_count, u->logins, nt_kind);
}

void sam_probe(sam_user_t *u, char *buf, size_t buf_len) {
    size_t pos = 0;
    pos += snprintf(buf + pos, buf_len - pos,
        "F block for %s (RID 0x%08X), %zu bytes\n"
        "  RID               @ F+0x30 = 0x%08X\n"
        "  Account control   @ F+0x38 = 0x%04X\n"
        "  BadPasswordCount  @ F+0x3E = %u\n\n",
        u->username, u->rid, u->fblock_len,
        (u->fblock_len > F_RID_OFFSET + 4) ? le32(u->fblock + F_RID_OFFSET) : 0,
        u->account_control, u->bad_password_count);
    for (size_t off = 0; off < u->fblock_len && pos < buf_len; off += 16) {
        size_t chunk = MIN(16, u->fblock_len - off);
        pos += snprintf(buf + pos, buf_len - pos, "F+%04zX: ", off);
        for (size_t i = 0; i < chunk; i++)
            pos += snprintf(buf + pos, buf_len - pos, "%02X ", u->fblock[off + i]);
        for (size_t i = chunk; i < 16; i++)
            pos += snprintf(buf + pos, buf_len - pos, "   ");
        pos += snprintf(buf + pos, buf_len - pos, "  ");
        for (size_t i = 0; i < chunk; i++) {
            uint8_t c = u->fblock[off + i];
            pos += snprintf(buf + pos, buf_len - pos, "%c",
                            (c >= 32 && c < 127) ? (char)c : '.');
        }
        const char *tag = "";
        if (off == F_RID_OFFSET) tag = "  <-- RID";
        else if (off == F_ACB_OFFSET) tag = "  <-- ACB";
        else if (off == F_BADPW_OFFSET) tag = "  <-- BadPasswordCount";
        pos += snprintf(buf + pos, buf_len - pos, "%s\n", tag);
    }
}

int sam_show_password(hive_t *h, uint32_t rid, uint8_t bootkey[16],
                      const uint8_t *hash_out, bool hash_valid) {
    /* Display password status for a user in the SAM hive.
     * If bootkey is provided (non-zero) and hash is revision 2 (AES),
     * attempt AES-128-CBC decryption.
     *
     * hash_out: pointer to 16-byte NTLM hash (or NULL if blank/legacy)
     * hash_valid: whether the hash is valid (non-zero bytes)
     *
     * Returns 0 on success, -1 on failure.
     */
    sam_user_t *users = NULL;
    size_t n = 0;

    /* Enumerate all users to find the one matching RID */
    int rc = sam_enumerate(h, &users, &n);
    if (rc != 0) { sam_free(users, n); return -1; }

    sam_user_t *target = NULL;
    for (size_t i = 0; i < n; i++) {
        if (users[i].rid == rid) {
            target = &users[i];
            break;
        }
    }

    if (!target) { sam_free(users, n); return -1; }

    /* Display user info */
    printf("User: %s (RID 0x%08X)\n", target->username, target->rid);
    printf("Password present: %s\n", target->has_password ? "yes" : "no (blank)");
    printf("Account disabled: %s\n", target->is_disabled ? "yes" : "no");
    printf("Account locked: %s\n", target->is_locked ? "yes" : "no");
    printf("NTLM hash revision: %d (0=none, 1=RC4/DES, 2=AES)\n", target->nt_revision);

    /* Show NTLM hash if present */
    if (hash_valid && hash_out != NULL) {
        printf("NTLM hash: ");
        for (int i = 0; i < 16; i++) printf("%02x", hash_out[i]);
        printf("\n");

        /* Attempt decryption if bootkey provided and rev is 2 */
        if (bootkey != NULL && bootkey[0] != 0 && target->nt_revision == 2) {
            printf("AES-128-CBC decryption (rev 2):\n");
            uint8_t decrypted[32] = {0};
            /* AES-128-CBC decrypt: key=bootkey, IV=hash_out (first 16 bytes),
               ciphertext=hash_out+16, output=decrypted */
            aes128_cbc(bootkey, hash_out, hash_out + 16, 16,
                       decrypted, false); /* decrypt */
            printf("Decrypted (first 32 bytes): ");
            for (int i = 0; i < 32 && decrypted[i] != 0; i++) printf("%02x", decrypted[i]);
            printf("\n");
            /* Strip PKCS#7 padding */
            int pad_len = decrypted[31];
            if (pad_len >= 1 && pad_len <= 16) {
                printf("After PKCS#7 unpadding: ");
                for (int i = 0; i < 32 - pad_len; i++) printf("%02x", decrypted[i]);
                printf(" (pad bytes: 0x%02X)\n", pad_len);
            } else {
                printf("No valid PKCS#7 padding detected.\n");
            }
        }
    } else {
        printf("No NTLM hash available (blank password or legacy format rev %d).\n",
               target->nt_revision);
    }

    sam_free(users, n);
    return 0;
}
