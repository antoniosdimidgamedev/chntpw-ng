#ifndef CHNTPW_NG_H
#define CHNTPW_NG_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define CHNTPW_NG_VERSION "1.1.3"

/* ---------- REGF layout ---------- */
#define HIVE_BASE           0x1000u     /* first hbin starts here */
#define REGF_CSUM_OFFSET    0x1FCu      /* XOR-32 checksum of 0x000..0x1FB */
#define REGF_NO_CELL        0xFFFFFFFFu
#define REGF_FLAG_COMP_NAME 0x0020u     /* nk flags: compressed ASCII name */
#define VK_FLAG_COMP_NAME   0x0001u     /* vk flags: compressed ASCII name */
#define VK_DATA_INLINE      0x80000000u /* vk data size bit: data in DataOffset field */

/* ---------- registry cell signatures ---------- */
#define CELL_NK 0x6b6e   /* "nk" little-endian */
#define CELL_VK 0x6b76   /* "vk" */
#define CELL_LF 0x666c   /* "lf" */
#define CELL_LH 0x686c   /* "lh" */
#define CELL_LI 0x696c   /* "li" */
#define CELL_RI 0x6972   /* "ri" */
#define CELL_SK 0x6b73   /* "sk" */
#define CELL_HBIN 0x6e696268u /* "hbin" */

/* ---------- registry value types ---------- */
#define REG_NONE        0
#define REG_SZ          1
#define REG_EXPAND_SZ   2
#define REG_BINARY      3
#define REG_DWORD       4
#define REG_MULTI_SZ    7
#define REG_QWORD       11

/* ---------- SAM F-block offsets (Win8/10/11) ---------- */
#define F_RID_OFFSET        0x30u   /* u32 RID */
#define F_ACB_OFFSET        0x38u   /* u16 account control bits */
#define F_BADPW_OFFSET      0x3Eu   /* u16 bad password count */
#define F_LOGINS_OFFSET     0x40u   /* u16 logon count */
#define ACCOUNT_F_LOCKOUT   0x54u   /* u16 lockout threshold in Account\F */

/* ---------- SAM ACB (Account Control Bits) ---------- */
#define ACB_DISABLED     0x0001u
#define ACB_HOMDIRREQ    0x0002u
#define ACB_PWNOTREQ     0x0004u
#define ACB_TEMPDUP      0x0008u
#define ACB_NORMAL       0x0010u
#define ACB_MNS          0x0020u
#define ACB_DOMTRUST     0x0040u
#define ACB_WSTRUST      0x0080u
#define ACB_SVRTRUST     0x0100u
#define ACB_PWNOEXP      0x0200u
#define ACB_AUTOLOCK     0x0400u

/* ---------- SAM V-block descriptor table ---------- */
#define V_DATA_BASE      0xCCu      /* descriptors are relative to V + 0xCC */
#define V_DESC_COUNT     21
#define V_FULLNAME_DESC  0x18u
#define V_COMMENT_DESC   0x24u
#define V_LM_DESC        0x9Cu
#define V_NT_DESC        0xA8u

#define HASH_BUFFER_SIZE 16
#define SAM_HASH_REV1_SIZE 20
#define SAM_HASH_REV2_SIZE 56

/* ---------- Hive header ---------- */
typedef struct {
    uint32_t primary_sequence;
    uint32_t secondary_sequence;
    uint64_t last_modification;
    uint32_t major_version;
    uint32_t minor_version;
    uint32_t hive_type;
    uint32_t format_version;
    uint32_t root_offset;          /* relative to HIVE_BASE */
    uint32_t hive_bins_data_size;
    uint32_t clustering_factor;
    uint32_t checksum;             /* stored at REGF_CSUM_OFFSET */
    uint32_t computed_checksum;    /* XOR-32 of header bytes 0..0x1FB */
} hive_header_t;

/* ---------- Value ---------- */
typedef struct {
    char     name[256];
    uint32_t offset;          /* relative offset of vk cell */
    uint32_t type;
    uint32_t data_size;       /* logical data length (inline bit stripped) */
    uint32_t data_offset;     /* relative offset of data cell, or inline bytes */
    bool     inline_data;
    uint16_t flags;
    uint8_t *raw;             /* owned copy of value data */
    size_t   raw_len;
} reg_value_t;

/* ---------- Key ---------- */
typedef struct {
    char     name[256];
    uint32_t offset;          /* relative offset of nk cell */
    uint32_t parent_offset;   /* relative offset, REGF_NO_CELL for root */
    uint16_t flags;
    uint64_t last_modification;
    uint32_t subkey_count;
    uint32_t value_count;
    uint32_t subkey_list_offset;
    uint32_t value_list_offset;
    uint32_t class_offset;
    uint16_t class_len;
} reg_key_t;

/* ---------- Hive ---------- */
typedef struct {
    uint8_t      *buf;
    size_t        buf_len;
    uint32_t      root_offset;
    hive_header_t header;
    bool          header_clean; /* seq1 == seq2 and checksum valid */
} hive_t;

/* ---------- SAM user ---------- */
typedef struct {
    char     username[256];
    uint32_t rid;
    uint32_t key_offset;        /* relative offset of RID key */
    uint32_t name_offset;       /* relative offset of Names\<user> key */
    uint32_t f_value_offset;    /* relative offset of F vk cell */
    uint32_t v_value_offset;    /* relative offset of V vk cell */
    uint8_t  fblock[512];
    size_t   fblock_len;
    uint8_t *vblock;            /* owned copy of V value data */
    size_t   vblock_len;
    char     full_name[256];
    char     comment[256];
    uint16_t account_control;
    uint16_t bad_password_count;
    uint16_t logins;
    uint8_t  lm_hash[HASH_BUFFER_SIZE]; /* decrypted NTLM/LM hash, if key known */
    uint8_t  nt_hash[HASH_BUFFER_SIZE];
    bool     has_password;
    bool     is_disabled;
    bool     is_locked;
    uint8_t  nt_revision;       /* 0 none, 1 RC4/DES, 2 AES */
    uint8_t  lm_revision;
} sam_user_t;

/* ---------- hive.c ---------- */
int  hive_load(const char *path, hive_t *h);
void hive_unload(hive_t *h);
int  hive_commit(hive_t *h, const char *path, bool backup);
reg_key_t hive_root_key(hive_t *h);
int  hive_find_subkey(hive_t *h, reg_key_t *parent, const char *name, reg_key_t *out);
int  hive_find_path(hive_t *h, const char *path, reg_key_t *out);
int  hive_find_path_scanner(hive_t *h, const char *path, reg_key_t *out);
typedef struct {
    uint32_t offset;
    uint32_t data_offset;
    char     name[256];
    uint32_t parent_offset;
    uint32_t subkey_count;
    uint32_t value_count;
    uint32_t subkey_list_offset;
    uint32_t value_list_offset;
    uint32_t class_offset;
    uint16_t class_len;
} scan_key_t;
int  hive_scan_all_keys(hive_t *h, scan_key_t **out, size_t *count);
int  hive_key_values(hive_t *h, reg_key_t *key, reg_value_t **out, size_t *count);
int  hive_key_subkeys(hive_t *h, reg_key_t *key, reg_key_t **out, size_t *count);
int  hive_value_by_name(hive_t *h, reg_key_t *key, const char *name, reg_value_t *out);
int  hive_read_class_name(hive_t *h, uint32_t class_off, uint16_t byte_len,
                          char *out, size_t out_len);
int  hive_get_value_by_cell(hive_t *h, uint32_t vk_rel, reg_value_t *out);
int  hive_write_value_by_cell(hive_t *h, uint32_t vk_rel,
                              const uint8_t *data, size_t len);
void reg_value_free(reg_value_t *v);
int  parse_key(hive_t *h, uint32_t cell_off, reg_key_t *key);

/* ---------- sam.c ---------- */
int  sam_enumerate(hive_t *h, sam_user_t **out, size_t *count);
void sam_free(sam_user_t *users, size_t count);
int  sam_bootkey_from_system(const char *system_path, uint8_t bootkey[16]);
int  sam_hbootkey(hive_t *h, const uint8_t bootkey[16], uint8_t hbootkey[16]);
int  sam_reset_password(sam_user_t *u, hive_t *h, const char *hive_path,
                        const char *system_path, const char *password,
                        bool clear_lockout, bool clear_disable,
                        bool write, bool backup, char *msg, size_t msg_len);
int  sam_unlock(sam_user_t *u, hive_t *h, const char *hive_path,
                bool write, bool backup, char *msg, size_t msg_len);
void sam_format_table(sam_user_t *users, size_t count, char *buf, size_t buf_len);
void sam_format_detail(sam_user_t *u, char *buf, size_t buf_len);
void sam_probe(sam_user_t *u, char *buf, size_t buf_len);

/* ---------- crypto.c ---------- */
void md4(const uint8_t *data, size_t len, uint8_t digest[16]);
void md5(const uint8_t *data, size_t len, uint8_t digest[16]);
void rc4(const uint8_t *key, size_t key_len, const uint8_t *data,
         size_t data_len, uint8_t *out);
void aes128_cbc(const uint8_t key[16], const uint8_t iv[16],
                const uint8_t *in, size_t len, uint8_t *out, bool encrypt);
void des_ecb(const uint8_t key[8], const uint8_t in[8], uint8_t out[8], bool encrypt);
void ntlm_hash(const char *password, uint8_t out[16]);
void lm_hash(const char *password, uint8_t out[16]);
void sid_to_des_keys(uint32_t rid, uint8_t k1[8], uint8_t k2[8]);
int sam_show_password(hive_t *h, uint32_t rid, uint8_t bootkey[16],
                      const uint8_t *hash_out, bool hash_valid);

/* ---------- util ---------- */
uint32_t le32(const uint8_t *p);
uint16_t le16(const uint8_t *p);
uint64_t le64(const uint8_t *p);
void le32_store(uint8_t *p, uint32_t v);
void le16_store(uint8_t *p, uint16_t v);
const char *value_type_name(uint32_t t);

#endif /* CHNTPW_NG_H */
