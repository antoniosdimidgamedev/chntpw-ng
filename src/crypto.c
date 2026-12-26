/* crypto.c — MD4, MD5, RC4, DES, AES-128-CBC and NTLM/LM primitives for chntpw-ng.
 *
 * Pure C, no external dependencies.  Implements the algorithms used by
 * Windows 8/10/11 to derive and encrypt SAM password hashes (both the legacy
 * RC4/DES scheme and the Windows 10 v1607+ AES-128-CBC scheme).
 */

#include "chntpw_ng.h"
#include <string.h>
#include <stdlib.h>

#ifndef MIN
#define MIN(a,b) ((a) < (b) ? (a) : (b))
#endif

/* ---------------- MD4 ---------------- */

static uint32_t md4_rotl(uint32_t x, uint32_t n)
{
    return (x << n) | (x >> (32 - n));
}

void md4(const uint8_t *data, size_t len, uint8_t digest[16])
{
    uint32_t a0 = 0x67452301u, b0 = 0xEFCDAB89u;
    uint32_t c0 = 0x98BADCFEu, d0 = 0x10325476u;

    uint64_t bit_len = (uint64_t)len * 8;

    /* Padding: 0x80 then zeros until length in bits == 448 mod 512 */
    size_t padded = len + 1;
    while ((padded * 8) % 512 != 448)
        padded++;
    padded += 8; /* room for 64-bit length */

    uint8_t *msg = (uint8_t *)malloc(padded);
    if (!msg) return;
    memcpy(msg, data, len);
    msg[len] = 0x80;
    memset(msg + len + 1, 0, padded - len - 9);
    for (int i = 0; i < 8; i++)
        msg[padded - 8 + i] = (uint8_t)(bit_len >> (8 * i));

    for (size_t off = 0; off < padded; off += 64) {
        uint32_t X[16];
        for (int i = 0; i < 16; i++)
            X[i] = le32(msg + off + i * 4);

        uint32_t A = a0, B = b0, C = c0, D = d0;

        /* Round 1 */
        uint32_t r1_k[] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
        uint32_t r1_s[] = {3,7,11,19,3,7,11,19,3,7,11,19,3,7,11,19};
        for (int i = 0; i < 16; i++) {
            A = md4_rotl(A + ((B & C) | (~B & D)) + X[r1_k[i]], r1_s[i]);
            uint32_t t = D; D = C; C = B; B = A; A = t;
        }
        /* Round 2 */
        uint32_t r2_k[] = {0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15};
        uint32_t r2_s[] = {3,5,9,13,3,5,9,13,3,5,9,13,3,5,9,13};
        for (int i = 0; i < 16; i++) {
            A = md4_rotl(A + ((B & C) | (B & D) | (C & D)) + X[r2_k[i]] + 0x5A827999u, r2_s[i]);
            uint32_t t = D; D = C; C = B; B = A; A = t;
        }
        /* Round 3 */
        uint32_t r3_k[] = {0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15};
        uint32_t r3_s[] = {3,9,11,15,3,9,11,15,3,9,11,15,3,9,11,15};
        for (int i = 0; i < 16; i++) {
            A = md4_rotl(A + (B ^ C ^ D) + X[r3_k[i]] + 0x6ED9EBA1u, r3_s[i]);
            uint32_t t = D; D = C; C = B; B = A; A = t;
        }

        a0 += A; b0 += B; c0 += C; d0 += D;
    }

    le32_store(digest + 0, a0);
    le32_store(digest + 4, b0);
    le32_store(digest + 8, c0);
    le32_store(digest + 12, d0);

    free(msg);
}

/* ---------------- RC4 ---------------- */

void rc4(const uint8_t *key, size_t key_len,
         const uint8_t *data, size_t data_len, uint8_t *out)
{
    if (key_len == 0) return;
    uint8_t s[256];
    for (int i = 0; i < 256; i++) s[i] = (uint8_t)i;
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {
        j = (uint8_t)(j + s[i] + key[i % key_len]);
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
    uint8_t i = 0; j = 0;
    for (size_t k = 0; k < data_len; k++) {
        i = (uint8_t)(i + 1);
        j = (uint8_t)(j + s[i]);
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
        out[k] = (uint8_t)(data[k] ^ s[(s[i] + s[j]) & 0xFF]);
    }
}

/* ---------------- NTLM hash ---------------- */

void ntlm_hash(const char *password, uint8_t out[16])
{
    size_t len = strlen(password);
    size_t wlen = len * 2;
    uint8_t *utf16 = (uint8_t *)malloc(wlen + 2);
    if (!utf16) return;
    for (size_t i = 0; i < len; i++) {
        utf16[i * 2]     = (uint8_t)password[i];
        utf16[i * 2 + 1] = 0;
    }
    utf16[wlen] = 0;
    utf16[wlen + 1] = 0;
    md4(utf16, wlen, out);
    free(utf16);
}

/* ---------------- MD5 (RFC 1321) ---------------- */

static uint32_t md5_rotl(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}

void md5(const uint8_t *data, size_t len, uint8_t digest[16]) {
    static const uint32_t K[64] = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,
        0xa8304613u,0xfd469501u,0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,
        0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,0xf61e2562u,0xc040b340u,
        0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,
        0x676f02d9u,0x8d2a4c8au,0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,
        0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,0x289b7ec6u,0xeaa127fau,
        0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,
        0xffeff47du,0x85845dd1u,0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,
        0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
    };
    static const uint32_t S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };

    size_t padded = len + 1;
    while ((padded % 64) != 56) padded++;
    padded += 8;
    uint8_t *msg = (uint8_t *)calloc(1, padded);
    if (!msg) return;
    if (len) memcpy(msg, data, len);
    msg[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) msg[padded - 8 + i] = (uint8_t)(bits >> (8 * i));

    uint32_t a0 = 0x67452301u, b0 = 0xefcdab89u, c0 = 0x98badcfeu, d0 = 0x10325476u;
    for (size_t off = 0; off < padded; off += 64) {
        uint32_t X[16];
        for (int i = 0; i < 16; i++) X[i] = le32(msg + off + 4 * i);
        uint32_t A = a0, B = b0, C = c0, D = d0;
        for (int i = 0; i < 64; i++) {
            uint32_t F, g;
            if (i < 16)      { F = (B & C) | (~B & D);            g = (uint32_t)i; }
            else if (i < 32) { F = (D & B) | (~D & C);            g = (5u * i + 1u) % 16u; }
            else if (i < 48) { F = B ^ C ^ D;                     g = (3u * i + 5u) % 16u; }
            else             { F = C ^ (B | ~D);                  g = (7u * i) % 16u; }
            uint32_t tmp = D;
            D = C; C = B;
            B = B + md5_rotl(A + F + K[i] + X[g], S[i]);
            A = tmp;
        }
        a0 += A; b0 += B; c0 += C; d0 += D;
    }
    le32_store(digest + 0, a0);
    le32_store(digest + 4, b0);
    le32_store(digest + 8, c0);
    le32_store(digest + 12, d0);
    free(msg);
}

/* ---------------- DES (FIPS 46-3, ECB) ---------------- */

static const uint8_t DES_IP[64] = {
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7
};
static const uint8_t DES_FP[64] = {
    40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25
};
static const uint8_t DES_E[48] = {
    32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
    16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1
};
static const uint8_t DES_P[32] = {
    16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
};
static const uint8_t DES_PC1[56] = {
    57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,
    59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,
    31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,
    29,21,13,5,28,20,12,4
};
static const uint8_t DES_PC2[48] = {
    14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32
};
static const uint8_t DES_SHIFTS[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
static const uint8_t DES_SBOX[8][64] = {
    {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
      4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13},
    {15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
      0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9},
    {10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
      13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12},
    {7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
      10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14},
    {2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
      4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3},
    {12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
      9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13},
    {4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
      1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12},
    {13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
      7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}
};

static uint64_t bit_get(const uint8_t *bits, int n) {
    return (bits[n / 8] >> (7 - (n % 8))) & 1u;
}
static void bit_set(uint8_t *bits, int n, uint64_t v) {
    if (v) bits[n / 8] |= (uint8_t)(1u << (7 - (n % 8)));
}

static void des_key_schedule(const uint8_t key[8], uint64_t sk[16], bool encrypt) {
    uint8_t pc1[56];
    for (int i = 0; i < 56; i++) pc1[i] = (uint8_t)bit_get(key, DES_PC1[i] - 1);
    /* Compute subkeys round by round. */
    for (int i = 0; i < 56; i++) pc1[i] = (uint8_t)bit_get(key, DES_PC1[i] - 1);
    for (int r = 0; r < 16; r++) {
        for (int half = 0; half < 2; half++) {
            uint8_t *c = pc1 + half * 28;
            int sh = DES_SHIFTS[r];
            for (int s = 0; s < sh; s++) {
                uint8_t t = c[0];
                memmove(c, c + 1, 27);
                c[27] = t;
            }
        }
        uint64_t k = 0;
        for (int i = 0; i < 48; i++)
            k = (k << 1) | pc1[DES_PC2[i] - 1];
        sk[r] = k;
    }
    (void)encrypt;
}

static void des_crypt(const uint8_t key[8], const uint8_t in[8],
                      uint8_t out[8], bool encrypt)
{
    uint64_t sk[16];
    des_key_schedule(key, sk, true);
    memset(out, 0, 8);
    uint8_t bits[64];
    for (int i = 0; i < 64; i++)
        bits[i] = (uint8_t)bit_get(in, DES_IP[i] - 1);
    uint8_t L[32], R[32];
    memcpy(L, bits, 32);
    memcpy(R, bits + 32, 32);
    for (int r = 0; r < 16; r++) {
        uint8_t exp[48], mixed[48];
        for (int i = 0; i < 48; i++) exp[i] = R[DES_E[i] - 1];
        uint64_t k = sk[encrypt ? r : 15 - r];
        for (int i = 0; i < 48; i++) {
            uint64_t kb = (k >> (47 - i)) & 1u;
            mixed[i] = (uint8_t)(exp[i] ^ kb);
        }
        uint8_t sout[32];
        for (int i = 0; i < 8; i++) {
            int b = (mixed[6*i+1] << 3) | (mixed[6*i+2] << 2) |
                    (mixed[6*i+3] << 1) | mixed[6*i+4];
            int row = (mixed[6*i] << 1) | mixed[6*i+5];
            uint8_t v = DES_SBOX[i][row * 16 + b];
            for (int j = 0; j < 4; j++) sout[4*i + j] = (v >> (3 - j)) & 1u;
        }
        uint8_t f[32];
        for (int i = 0; i < 32; i++) f[i] = sout[DES_P[i] - 1];
        uint8_t newR[32];
        for (int i = 0; i < 32; i++) newR[i] = L[i] ^ f[i];
        memcpy(L, R, 32);
        memcpy(R, newR, 32);
    }
    uint8_t pre[64];
    memcpy(pre, R, 32);
    memcpy(pre + 32, L, 32);
    for (int i = 0; i < 64; i++)
        bit_set(out, i, pre[DES_FP[i] - 1]);
}

void des_ecb(const uint8_t key[8], const uint8_t in[8], uint8_t out[8], bool encrypt) {
    des_crypt(key, in, out, encrypt);
}

/* ---------------- AES-128-CBC (FIPS 197) ---------------- */

static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
static const uint8_t AES_INV_SBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0));
}
static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return p;
}

static void aes128_expand(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    uint8_t rcon = 1;
    for (int i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + (i - 1) * 4, 4);
        if (i % 4 == 0) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(AES_SBOX[t[1]] ^ rcon);
            t[1] = AES_SBOX[t[2]];
            t[2] = AES_SBOX[t[3]];
            t[3] = AES_SBOX[tmp];
            rcon = xtime(rcon);
        }
        for (int j = 0; j < 4; j++)
            rk[i * 4 + j] = (uint8_t)(rk[(i - 4) * 4 + j] ^ t[j]);
    }
}

static void aes128_block(const uint8_t rk[176], const uint8_t in[16],
                         uint8_t out[16], bool encrypt)
{
    uint8_t s[16];
    memcpy(s, in, 16);
    if (encrypt) {
        for (int i = 0; i < 16; i++) s[i] ^= rk[i];
        for (int r = 1; r <= 10; r++) {
            for (int i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
            /* ShiftRows */
            uint8_t t[16];
            t[0]=s[0]; t[1]=s[5]; t[2]=s[10]; t[3]=s[15];
            t[4]=s[4]; t[5]=s[9]; t[6]=s[14]; t[7]=s[3];
            t[8]=s[8]; t[9]=s[13]; t[10]=s[2]; t[11]=s[7];
            t[12]=s[12]; t[13]=s[1]; t[14]=s[6]; t[15]=s[11];
            memcpy(s, t, 16);
            if (r < 10) {
                for (int c = 0; c < 4; c++) {
                    uint8_t *b = s + 4 * c;
                    uint8_t a0 = b[0], a1 = b[1], a2 = b[2], a3 = b[3];
                    b[0] = (uint8_t)(gmul(a0,2) ^ gmul(a1,3) ^ a2 ^ a3);
                    b[1] = (uint8_t)(a0 ^ gmul(a1,2) ^ gmul(a2,3) ^ a3);
                    b[2] = (uint8_t)(a0 ^ a1 ^ gmul(a2,2) ^ gmul(a3,3));
                    b[3] = (uint8_t)(gmul(a0,3) ^ a1 ^ a2 ^ gmul(a3,2));
                }
            }
            for (int i = 0; i < 16; i++) s[i] ^= rk[r * 16 + i];
        }
    } else {
        for (int i = 0; i < 16; i++) s[i] ^= rk[160 + i];
        for (int r = 9; r >= 0; r--) {
            /* InvShiftRows */
            uint8_t t[16];
            t[0]=s[0]; t[1]=s[13]; t[2]=s[10]; t[3]=s[7];
            t[4]=s[4]; t[5]=s[1]; t[6]=s[14]; t[7]=s[11];
            t[8]=s[8]; t[9]=s[5]; t[10]=s[2]; t[11]=s[15];
            t[12]=s[12]; t[13]=s[9]; t[14]=s[6]; t[15]=s[3];
            memcpy(s, t, 16);
            for (int i = 0; i < 16; i++) s[i] = AES_INV_SBOX[s[i]];
            for (int i = 0; i < 16; i++) s[i] ^= rk[r * 16 + i];
            if (r > 0) {
                for (int c = 0; c < 4; c++) {
                    uint8_t *b = s + 4 * c;
                    uint8_t a0 = b[0], a1 = b[1], a2 = b[2], a3 = b[3];
                    b[0] = (uint8_t)(gmul(a0,14) ^ gmul(a1,11) ^ gmul(a2,13) ^ gmul(a3,9));
                    b[1] = (uint8_t)(gmul(a0,9) ^ gmul(a1,14) ^ gmul(a2,11) ^ gmul(a3,13));
                    b[2] = (uint8_t)(gmul(a0,13) ^ gmul(a1,9) ^ gmul(a2,14) ^ gmul(a3,11));
                    b[3] = (uint8_t)(gmul(a0,11) ^ gmul(a1,13) ^ gmul(a2,9) ^ gmul(a3,14));
                }
            }
        }
    }
    memcpy(out, s, 16);
}

void aes128_cbc(const uint8_t key[16], const uint8_t iv[16],
                const uint8_t *in, size_t len, uint8_t *out, bool encrypt)
{
    uint8_t rk[176];
    aes128_expand(key, rk);
    uint8_t prev[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0; off + 16 <= len; off += 16) {
        uint8_t inblk[16];
        if (encrypt) {
            for (int i = 0; i < 16; i++) inblk[i] = (uint8_t)(in[off + i] ^ prev[i]);
            aes128_block(rk, inblk, out + off, true);
            memcpy(prev, out + off, 16);
        } else {
            aes128_block(rk, in + off, inblk, false);
            for (int i = 0; i < 16; i++) out[off + i] = (uint8_t)(inblk[i] ^ prev[i]);
            memcpy(prev, in + off, 16);
        }
    }
}

/* ---------------- LM hash & SID key derivation ---------------- */

static uint8_t des_odd_parity(uint8_t b) {
    b &= 0xFEu;
    int ones = 0;
    for (int i = 1; i < 8; i++) if ((b >> i) & 1) ones++;
    return (uint8_t)(b | ((ones % 2 == 0) ? 1u : 0u));
}

static void sidbytes_to_key(const uint8_t s[7], uint8_t key[8]) {
    key[0] = des_odd_parity((uint8_t)(s[0] >> 1));
    key[1] = des_odd_parity((uint8_t)(((s[0] & 0x01) << 6) | (s[1] >> 2)));
    key[2] = des_odd_parity((uint8_t)(((s[1] & 0x03) << 5) | (s[2] >> 3)));
    key[3] = des_odd_parity((uint8_t)(((s[2] & 0x07) << 4) | (s[3] >> 4)));
    key[4] = des_odd_parity((uint8_t)(((s[3] & 0x0F) << 3) | (s[4] >> 5)));
    key[5] = des_odd_parity((uint8_t)(((s[4] & 0x1F) << 2) | (s[5] >> 6)));
    key[6] = des_odd_parity((uint8_t)(((s[5] & 0x3F) << 1) | (s[6] >> 7)));
    key[7] = des_odd_parity((uint8_t)(s[6] & 0x7F));
}

void sid_to_des_keys(uint32_t rid, uint8_t k1[8], uint8_t k2[8]) {
    uint8_t s[4] = {
        (uint8_t)(rid & 0xFF), (uint8_t)((rid >> 8) & 0xFF),
        (uint8_t)((rid >> 16) & 0xFF), (uint8_t)((rid >> 24) & 0xFF)
    };
    uint8_t b1[7], b2[7];
    memcpy(b1, s, 4);
    memcpy(b1 + 4, s, 3);
    b2[0] = s[3];
    memcpy(b2 + 1, s, 3);
    b2[4] = s[3];
    b2[5] = s[0];
    b2[6] = s[1];
    sidbytes_to_key(b1, k1);
    sidbytes_to_key(b2, k2);
}

void lm_hash(const char *password, uint8_t out[16]) {
    static const uint8_t magic[8] = { 'K','G','S','!','@','#','$','%' };
    uint8_t pw[14] = {0};
    size_t len = MIN(strlen(password), (size_t)14);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)password[i];
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        pw[i] = c;
    }
    for (int half = 0; half < 2; half++) {
        const uint8_t *p = pw + half * 7;
        uint8_t key[8];
        key[0] = des_odd_parity(p[0]);
        key[1] = des_odd_parity((uint8_t)((p[0] << 7) | (p[1] >> 1)));
        key[2] = des_odd_parity((uint8_t)((p[1] << 6) | (p[2] >> 2)));
        key[3] = des_odd_parity((uint8_t)((p[2] << 5) | (p[3] >> 3)));
        key[4] = des_odd_parity((uint8_t)((p[3] << 4) | (p[4] >> 4)));
        key[5] = des_odd_parity((uint8_t)((p[4] << 3) | (p[5] >> 5)));
        key[6] = des_odd_parity((uint8_t)((p[5] << 2) | (p[6] >> 6)));
        key[7] = des_odd_parity((uint8_t)(p[6] << 1));
        des_ecb(key, magic, out + half * 8, true);
    }
}

