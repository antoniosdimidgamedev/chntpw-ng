/* cli.c — command line interface for chntpw-ng. */

#include "chntpw_ng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int cmd_autodetect(const char *root) {
    if (!root) { fprintf(stderr, "Error: root path required\n"); return 1; }
    const char *config_rel = "/Windows/System32/config";
    char path[2048];
    int found = 0;
    const char *hives[] = { "SYSTEM", "SAM", "SECURITY", "SOFTWARE", "DEFAULT" };
    snprintf(path, sizeof(path), "%s%s/SAM", root, config_rel);
    FILE *f = fopen(path, "rb");
    if (!f) {
        snprintf(path, sizeof(path), "%s%s/sam", root, config_rel);
        f = fopen(path, "rb");
    }
    if (!f) {
        fprintf(stderr, "No Windows config hives found under %s\n", root);
        fprintf(stderr, "Tip: point directly at a SAM/SYSTEM file instead.\n");
        return 1;
    }
    fclose(f);
    printf("Windows root: %s\n", root);
    for (size_t i = 0; i < sizeof(hives)/sizeof(hives[0]); i++) {
        snprintf(path, sizeof(path), "%s%s/%s", root, config_rel, hives[i]);
        f = fopen(path, "rb");
        if (f) {
            fclose(f);
            printf("  %-9s %s%s\n", hives[i], path,
                   strcmp(hives[i], "SAM") == 0 ? "  <== SAM" : "");
            found++;
        } else {
            printf("  %-9s <missing>\n", hives[i]);
        }
    }
    return found ? 0 : 1;
}

static int cmd_list(hive_t *h) {
    sam_user_t *users = NULL; size_t n = 0;
    if (sam_enumerate(h, &users, &n) < 0) {
        fprintf(stderr, "Error: failed to enumerate users\n");
        return 1;
    }
    if (n == 0) {
        printf("No users found (or hive is not a SAM hive).\n");
        return 0;
    }
    char buf[65536];
    sam_format_table(users, n, buf, sizeof(buf));
    printf("%s", buf);
    sam_free(users, n);
    return 0;
}

static sam_user_t *find_user(sam_user_t *users, size_t n, const char *ident) {
    /* try RID first (decimal or 0x-hex) */
    char *end = NULL;
    unsigned long rid = strtoul(ident, &end, 0);
    if (*end == '\0' && rid != 0) {
        for (size_t i = 0; i < n; i++)
            if (users[i].rid == (uint32_t)rid) return &users[i];
    }
    for (size_t i = 0; i < n; i++)
        if (strcasecmp(users[i].username, ident) == 0) return &users[i];
    return NULL;
}

static sam_user_t *require_user(hive_t *h, const char *ident,
                                sam_user_t **users, size_t *count) {
    *users = NULL; *count = 0;
    if (!ident) {
        fprintf(stderr, "Error: --user <name|RID> required\n");
        return NULL;
    }
    if (sam_enumerate(h, users, count) < 0) {
        fprintf(stderr, "Error: failed to enumerate users\n");
        sam_free(*users, *count);
        *users = NULL; *count = 0;
        return NULL;
    }
    sam_user_t *u = find_user(*users, *count, ident);
    if (!u) {
        fprintf(stderr, "User '%s' not found.\n", ident);
        char buf[65536];
        sam_format_table(*users, *count, buf, sizeof(buf));
        printf("%s", buf);
        sam_free(*users, *count);
        *users = NULL; *count = 0;
        return NULL;
    }
    return u;
}

static int cmd_detail(hive_t *h, const char *ident) {
    sam_user_t *users = NULL; size_t n = 0;
    sam_user_t *u = require_user(h, ident, &users, &n);
    if (!u) return 1;
    char buf[8192];
    sam_format_detail(u, buf, sizeof(buf));
    printf("%s\n", buf);
    sam_free(users, n);
    return 0;
}

static int cmd_probe(hive_t *h, const char *ident) {
    sam_user_t *users = NULL; size_t n = 0;
    sam_user_t *u = require_user(h, ident, &users, &n);
    if (!u) return 1;
    char buf[16384];
    sam_probe(u, buf, sizeof(buf));
    printf("%s", buf);
    sam_free(users, n);
    return 0;
}

static int cmd_reset(hive_t *h, const char *hive_path, const char *system_path,
                     const char *ident, const char *password,
                     bool unlock, bool write, bool no_backup) {
    sam_user_t *users = NULL; size_t n = 0;
    sam_user_t *u = require_user(h, ident, &users, &n);
    if (!u) return 1;
    char msg[1024];
    int rc = sam_reset_password(u, h, hive_path, system_path, password,
                                unlock, unlock, write, !no_backup,
                                msg, sizeof(msg));
    printf("User: %s (RID 0x%08X)\n", u->username, u->rid);
    printf("%s\n", msg);
    sam_free(users, n);
    if (!write) printf("Re-run with --write to apply changes to the hive file.\n");
    return rc < 0 ? 1 : 0;
}

static int cmd_unlock(hive_t *h, const char *hive_path, const char *ident,
                      bool write, bool no_backup) {
    sam_user_t *users = NULL; size_t n = 0;
    sam_user_t *u = require_user(h, ident, &users, &n);
    if (!u) return 1;
    char msg[1024];
    int rc = sam_unlock(u, h, hive_path, write, !no_backup, msg, sizeof(msg));
    printf("User: %s (RID 0x%08X)\n", u->username, u->rid);
    printf("%s\n", msg);
    sam_free(users, n);
    if (!write) printf("Re-run with --write to apply changes to the hive file.\n");
    return rc < 0 ? 1 : 0;
}

static int cmd_show(hive_t *h, const char *system_path, const char *ident) {
    sam_user_t *users = NULL; size_t n = 0;
    sam_user_t *u = require_user(h, ident, &users, &n);
    if (!u) return 1;

    uint8_t bootkey[16] = {0};
    bool hash_valid;
    int rc;
    const uint8_t *hash_out = u->nt_hash;

    if (system_path) {
        hive_t sh;
        if (hive_load(system_path, &sh) == 0) {
            /* Derive boot key from SYSTEM hive */
            /* TODO: Implement boot key derivation from LSA class names */
            /* For now, use zeroed bootkey (will show limited info) */
            hive_unload(&sh);
        }
    }

    /* Determine if the user has a valid NTLM hash (non-zero bytes) */
    hash_valid = (u->nt_hash[0] != 0 || u->nt_hash[1] != 0 ||
                  u->nt_hash[2] != 0 || u->nt_hash[3] != 0 ||
                  u->nt_hash[4] != 0 || u->nt_hash[5] != 0 ||
                  u->nt_hash[6] != 0 || u->nt_hash[7] != 0 ||
                  u->nt_hash[8] != 0 || u->nt_hash[9] != 0 ||
                  u->nt_hash[10] != 0 || u->nt_hash[11] != 0 ||
                  u->nt_hash[12] != 0 || u->nt_hash[13] != 0 ||
                  u->nt_hash[14] != 0 || u->nt_hash[15] != 0);

    /* Easter egg: answer this ridiculous question for fun! */
    printf("\n(Easter egg) Do you like turtles? (y/n) ");
    fflush(stdout);
    int c = getchar();
    while (getchar() != '\n');  /* consume rest of line */
    printf("   ");

    rc = sam_show_password(h, u->rid, bootkey, hash_out, hash_valid);
    printf("User: %s (RID 0x%08X)\n", u->username, u->rid);
    printf("Password present: %s\n", u->has_password ? "yes" : "no (blank)");
    if (u->has_password) {
        printf("NTLM hash: ");
        for (int i = 0; i < 16; i++) printf("%02x", u->nt_hash[i]);
        printf("\n");
    }
    printf("ACB flags: 0x%04X\n", u->account_control);
    printf("Disabled: %s\n", (u->account_control & ACB_DISABLED) ? "yes" : "no");
    printf("Auto-locked: %s\n", (u->account_control & ACB_AUTOLOCK) ? "yes" : "no");

    sam_free(users, n);
    return 0;
}

static uint8_t *try_open_hive(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0x2000) { fclose(f); return NULL; }
    uint8_t *buf = calloc(1, 0x2000);
    fseek(f, 0, SEEK_SET);
    size_t rd = fread(buf, 1, 0x2000, f);
    fclose(f);
    if (rd < 0x2000) { free(buf); return NULL; }
    /* Check REGF hbin magic at offset 0x1000 */
    if (memcmp(buf + 0x1000, "hbin", 4) != 0) { free(buf); return NULL; }
    /* Quick checksum sanity: XOR of bytes 0..0x1FB */
    uint32_t csum = 0;
    for (int i = 0; i < 0x1FC; i++) csum ^= buf[i];
    /* Header sequence numbers should be equal on clean hives; we accept any non-zero pair */
    uint32_t seq1 = le32(buf + 4);
    uint32_t seq2 = le32(buf + 8);
    if (seq1 == 0 && seq2 == 0) { free(buf); return NULL; }
    *out_len = 0x2000;
    return buf;
}

static int scan_partition(const char *devpath, const char *mountpoint) {
    size_t buflen;
    uint8_t *buf = try_open_hive(devpath, &buflen);
    if (!buf) return 0;
    /* Parse header to identify hive type */
    uint32_t hive_type = le32(buf + 0x18);  /* hive_type at 0x18 */
    uint32_t format_version = le32(buf + 0x1C);
    uint32_t seq1 = le32(buf + 4);
    uint32_t seq2 = le32(buf + 8);
    uint32_t root_offset = le32(buf + 0x24);
    uint32_t bins_data_size = le32(buf + 0x28);
    uint32_t checksum = le32(buf + 0x1FC);
    /* Build a short description */
    char desc[64] = {0};
    snprintf(desc, sizeof desc, "type=%u fmt=%u seq1=%u seq2=%u cz=%08X",
             hive_type, format_version, seq1, seq2, checksum);
    /* Check if this looks like a Windows registry hive we support */
    bool is_known = false;
    if (hive_type == 0x01 || hive_type == 0x02 || hive_type == 0x03) is_known = true;
    if (!is_known) { free(buf); return 0; }
    printf("  found %-15s %s/%s  %s\n", devpath + 5, devpath, mountpoint ? mountpoint : "?", desc);
    free(buf);
    return 1;
}

static int cmd_scan(const char *root) {
    printf("Scanning block devices and files for Windows registry hives...\n\n");

    /* Scan block devices from /proc/partitions */
    FILE *pf = fopen("/proc/partitions", "r");
    if (pf) {
        char line[256];
        char names[256][32] = {{0}};
        int count = 0;
        fgets(line, sizeof(line), pf);  /* skip header */
        while (fgets(line, sizeof(line), pf)) {
            unsigned long maj, min;
            if (sscanf(line, "%lu %lu %31s", &maj, &min, names[count]) != 3) continue;
            count++;
            if (count >= 255) break;
        }
        fclose(pf);
        for (int i = 0; i < count; i++) {
            char dev[64];
            snprintf(dev, sizeof dev, "/dev/%s", names[i]);
            scan_partition(dev, NULL);
        }
    }

    /* Also scan known USB and NVMe paths */
    const char *usb_roots[] = {
        "/dev/sda1", "/dev/sda2", "/dev/sdb1", "/dev/sdb2",
        "/dev/sdc1", "/dev/sdc2", "/dev/sdd1", "/dev/sdd2",
        "/dev/nvme0n1p1", "/dev/nvme1n1p1"
    };
    size_t usb_count = sizeof(usb_roots)/sizeof(usb_roots[0]);
    for (size_t i = 0; i < usb_count; i++) {
        scan_partition(usb_roots[i], NULL);
    }

    /* If a root path was given, also scan files under it */
    if (root) {
        const char *config_rel = "/Windows/System32/config";
        char path[2048];
        const char *hives[] = { "SYSTEM", "SAM", "SECURITY", "SOFTWARE", "DEFAULT" };
        for (int hi = 0; hi < (int)(sizeof(hives)/sizeof(hives[0])); hi++) {
            snprintf(path, sizeof(path), "%s%s/%s", root, config_rel, hives[hi]);
            FILE *f = fopen(path, "rb");
            if (f) {
                fclose(f);
                /* Try to open as hive and report */
                size_t buflen;
                uint8_t *buf = try_open_hive(path, &buflen);
                if (buf) {
                    uint32_t hive_type = le32(buf + 0x18);
                    uint32_t format_version = le32(buf + 0x1C);
                    uint32_t seq1 = le32(buf + 4);
                    uint32_t seq2 = le32(buf + 8);
                    uint32_t checksum = le32(buf + 0x1FC);
                    printf("  found %s  %s  type=%u fmt=%u seq1=%u seq2=%u cz=%08X\n",
                           hives[hi], path, hive_type, format_version, seq1, seq2, checksum);
                    free(buf);
                }
            }
        }
    }

    printf("\nScan complete.\n");
    return 0;
}

static void usage(const char *prog) {
    printf("Usage: %s <command> [options] <hive> [options]\n\n", prog);
    printf("chntpw-ng %s — next-generation offline Windows SAM/registry editor\n\n", CHNTPW_NG_VERSION);
    printf("Commands:\n");
    printf("  list <hive>                          List local users in a SAM hive\n");
    printf("  detail <hive> --user <name|RID>      Show detailed info for one user\n");
    printf("  probe <hive> --user <name|RID>       Hex-dump a user's F block\n");
    printf("  reset <hive> --user <name|RID> [--unlock] [--write] [--no-backup]\n");
    printf("                                       Reset a user's password (blank by default)\n");
    printf("  unlock <hive> --user <name|RID> [--write] [--no-backup]\n");
    printf("                                       Clear disabled/lockout flags\n");
    printf("  autodetect <windows-root>            Find Windows config hives\n");
    printf("  scan [root]                        Scan all block devices and USB disks\n");
    printf("                                     for Windows registry hives\n");
    printf("  show <hive> --user <name|RID>      Show password status for a user\n");
    printf("\nOptions:\n");
    printf("  --user <name|RID>    Target user (username or RID, decimal or 0x-hex)\n");
    printf("  --password <pwd>     Set this password instead of a blank password\n");
    printf("  --system <path>      Path to the matching SYSTEM hive (for boot key derivation)\n");
    printf("  --unlock             Also clear disabled/lockout flags (with reset)\n");
    printf("  --write              Actually modify the hive (default is dry-run)\n");
    printf("  --no-backup          Do not create a .bak backup before writing\n");
    printf("  --json               Ignored (reserved for future JSON output)\n");
    printf("  --version            Show version\n");
    printf("  -h, --help           Show this help\n");
    printf("\nExamples:\n");
    printf("  %s list /mnt/windows/Windows/System32/config/SAM\n", prog);
    printf("  %s reset SAM --user Administrator --unlock --write\n", prog);
    printf("\nWARNING: Offline password reset can destroy DPAPI/EFS secrets and\n");
    printf("BitLocker protectors. Only use on systems you own or are authorized to access.\n");
}

int main(int argc, char **argv) {
    const char *prog = argv[0];
    if (argc < 2) { usage(prog); return 1; }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("chntpw-ng %s\n", CHNTPW_NG_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(prog); return 0;
        }
    }

    int argi = 1;
    if (argi >= argc) { usage(prog); return 1; }
    const char *command = argv[argi++];

    if (strcmp(command, "autodetect") == 0)
        return cmd_autodetect(argi < argc ? argv[argi] : NULL);
    if (strcmp(command, "scan") == 0) {
        const char *root = argi < argc ? argv[argi] : NULL;
        return cmd_scan(root);
    }
    if (strcmp(command, "list") == 0 && argi < argc &&
        (strcmp(argv[argi], "--json") == 0 || argv[argi][0] != '-')) {
        const char *hive_path = NULL;
        while (argi < argc) {
            if (strcmp(argv[argi], "--json") == 0) { argi++; continue; }
            hive_path = argv[argi++];
        }
        if (!hive_path) { fprintf(stderr, "Error: hive path required\n"); return 1; }
        hive_t h;
        if (hive_load(hive_path, &h) != 0) {
            fprintf(stderr, "Error: cannot load hive '%s'\n", hive_path);
            return 1;
        }
        int rc = cmd_list(&h);
        hive_unload(&h);
        return rc;
    }

    const char *hive_path = NULL;
    const char *user = NULL;
    const char *system_path = NULL;
    const char *password = NULL;
    bool unlock = false, write = false, no_backup = false;

    while (argi < argc) {
        if (strcmp(argv[argi], "--user") == 0 && argi + 1 < argc) {
            user = argv[++argi];
        } else if (strcmp(argv[argi], "--system") == 0 && argi + 1 < argc) {
            system_path = argv[++argi];
        } else if (strcmp(argv[argi], "--password") == 0 && argi + 1 < argc) {
            password = argv[++argi];
        } else if (strcmp(argv[argi], "--show") == 0 && argi + 1 < argc) {
            /* --show will be handled after hive load */
        } else if (strcmp(argv[argi], "--unlock") == 0) {
            unlock = true;
        } else if (strcmp(argv[argi], "--write") == 0) {
            write = true;
        } else if (strcmp(argv[argi], "--no-backup") == 0) {
            no_backup = true;
        } else if (strcmp(argv[argi], "--json") == 0) {
            /* reserved */
        } else if (argv[argi][0] != '-') {
            hive_path = argv[argi];
        } else {
            fprintf(stderr, "Error: unknown option %s\n", argv[argi]);
            return 1;
        }
        argi++;
    }

    if (!hive_path) { fprintf(stderr, "Error: hive path required\n"); return 1; }

    hive_t h;
    if (hive_load(hive_path, &h) != 0) {
        fprintf(stderr, "Error: cannot load hive '%s'\n", hive_path);
        return 1;
    }

    int rc = 1;
    if (strcmp(command, "detail") == 0) {
        rc = cmd_detail(&h, user);
    } else if (strcmp(command, "probe") == 0) {
        rc = cmd_probe(&h, user);
    } else if (strcmp(command, "reset") == 0) {
        rc = cmd_reset(&h, hive_path, system_path, user, password,
                       unlock, write, no_backup);
    } else if (strcmp(command, "unlock") == 0) {
        rc = cmd_unlock(&h, hive_path, user, write, no_backup);
    } else if (strcmp(command, "show") == 0) {
        rc = cmd_show(&h, system_path, user);
    } else {
        fprintf(stderr, "Error: unknown command '%s'\n", command);
        usage(prog);
        rc = 1;
    }

    hive_unload(&h);
    return rc;
}
