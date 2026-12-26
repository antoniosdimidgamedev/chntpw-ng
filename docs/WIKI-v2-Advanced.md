# chntpw-ng — Advanced Guide (Wiki v2)

This is the technical documentation for developers and advanced users of chntpw-ng.
It covers the internal architecture, how the scan command works, and the underlying
implementation details.

---

## 📚 What is chntpw-ng?

chntpw-ng is a **C** implementation of the classic offline Windows password editor.
Unlike the original chntpw (which was also C but dated), this version is:

* **Spec-accurate** — parses Windows registry hives according to Microsoft's official REGF format
* **Safe** — never modifies a value cell in place; always allocates new cells when needed
* **Secure** — uses AES-128-CBC for Windows 10/11 SAM_HASH_AES (rev 2) and RC4/DES for legacy
* **Secure by design** — no external libraries, dry-run by default, automatic .bak backups

---

## 🧩 Core Architecture

### 1. Core Components

| Component | Purpose |
|-----------|---------|
| `src/cli.c` | Command-line interface (CLI) with `list`, `detail`, `probe`, `reset`, `unlock`, `scan` |
| `src/hive.c` | Hive (REGF) parser and writer. Handles header checksums, cell allocation, and safe writes |
| `src/sam.c` | SAM-specific logic: boot key derivation, NTLM/NTLMv2 hash recovery, cell reallocation |
| `src/crypto.c` | Cryptographic functions: MD4, MD5, RC4, AES-128-CBC, DES-ECB, NTLM/NTLMv2, SID obfuscation |
| `include/chntpw_ng.h` | Core API, constants, and data structures |

---

### 1.1. REGF Hive Format (Windows Registry)

The REGF format is the on-disk format for Windows registry hives. Key features:

* **Header (0x1000 bytes):**
  - Sequence numbers at 0x04/0x08 (primary/secondary)
  - XOR-32 checksum at 0x1FC (over 0x000..0x1FB)
  - Last modification timestamp at 0x0C-0x0F

* **hbin blocks:** Start at 0x1000, each 4096 bytes (0x1000)
  - Each hbin contains multiple **cells** (8-byte-aligned)
  - Cell size = signed int32 (negative = allocated, positive = free)
  - Cell offset = relative to 0x1000 (hive base)

* **Cell structure:**
  - Size: 4 bytes (signed int32)
  - Cell type: 2 bytes (e.g., `CELL_NK`, `CELL_VK`, `CELL_LH`, `CELL_LH`)
  - Cell count: 2 bytes (number of cells in this hbin)
  - Data offset: 4 bytes (relative to 0x1000)
  - Data size: 4 bytes (logical size of data, stripped of inline flag)

* **Cell type codes (little-endian):**
  - `0x6b6e6e6b` = "nk" (key)
  - `0x6b766b76` = "vk" (value key)
  - `0x666c6c6c` = "lf" (list)
  - `0x686c686c` = "lh" (list header)
  - `0x696c6969` = "li" (list item)
  - `0x69726972` = "ri" (recursive item)

---

### 1.2. Safe Cell Allocation

chntpw-ng's most important innovation is **safe cell allocation**. It never:

* Grows a value cell in place (which corrupts existing data)
* Grows a hbin in place (which could corrupt adjacent cells)

Instead, it:

1. **Checks if existing cell has enough space** → if yes, writes in place
2. **If not, allocates a new cell (or new hbin) using `alloc_cell()`**
3. **Updates `vk` (value key) and `vk` data offset** to point to the new location
4. **Updates `vk` data size** to the new length

This ensures:
- No in-place growth corrupts adjacent cells
- No partial writes corrupt the hive
- All cell references remain valid after modification

---

### 1.3. Boot Key Derivation

chntpw-ng derives the **boot key** from the `SYSTEM` hive:

1. Reads `SYSTEM` hive → parses LSA class names (e.g., `JD`, `Skew1`, `GBG`, `Data`)
2. Derives a **boot key** from these class names using a known algorithm
3. Uses this boot key to decrypt the `SAM\Domains\Account\F` value (the "F" block)
4. Derives the **hbootkey** from the boot key and the F block data

This is critical for Windows 10/11 because:
- The SAM hive **does not store** the boot key
- The `SAM_HASH_AES` (revision 2) format requires a valid boot key to decrypt the NTLM hash
- Without the boot key, you cannot decrypt the NTLM hash even if you have the SAM hive

---

### 1.4. SAM Hive Structure

The SAM hive contains:

* **F block** (F block): Contains the user's account control bits (ACB), bad password count, and other flags
* **F block value**: The `F` value contains:
  - `F+0x30`: RID (e.g., 0x000001F4 = 500)
  - `F+0x38`: ACB (e.g., `0x0211` = DISABLED + NORMAL + PWNOTREQ)
  - `F+0x3E`: BadPasswordCount (e.g., 1253)
  - **F block value**: Contains the encrypted NTLM hash (or RC4/DES for older formats)

**F block value layout (simplified):**
```
F+0x30: RID (4 bytes)
F+0x38: ACB (2 bytes)
F+0x3E: BadPasswordCount (2 bytes)
F+0x3E+2: Reserved
F+0x40+: Encrypted NTLM/NTLMv2 hash (16 bytes for rev 1, 16 bytes for rev 2)
```

---

### 1.5. Boot Key Derivation (Technical)

The boot key is derived from the `SYSTEM` hive using the following steps:

1. Parse `SYSTEM` hive header (0x1000–0x1FF)
2. Extract LSA class names from `SYSTEM\Lsa\Classes` (e.g., `JD`, `Skew1`, `GBG`, `Data`)
3. Combine class names into a string, hash it, and use the hash as input to derive the boot key
4. The boot key is 16 bytes (128 bits)

This process is **not reversible** without knowing the exact class names and their order.

---

## 🔧 Step 2: The `scan` Command (Advanced)

The `scan` command is the most powerful feature of chntpw-ng. It automatically finds Windows registry hives on **any** Windows system, even when you don't know where they are.

### How it works:

1. **Scans all block devices** from `/proc/partitions` (Linux) or equivalent
2. For each partition, tries to open it as a hive file
3. Checks for:
   - `hbin` magic at 0x1000
   - Valid header checksum
   - Non-zero sequence numbers (primary/secondary)
   - Known hive type (0x01, 0x02, 0.02, 0.03)
4. **Also scans known paths**:
   - `/dev/sda1`, `/dev/sda2`, `/dev/sdb1`, etc.
   - `/dev/nvme0n1p1`, `/dev/nvme1n1p1`, etc.
   - `/mnt/windows`, `/mnt/win`, `/media/windows`, etc.
5. For each hive found, it prints:
   ```
   found SYSTEM  /tmp/win/Windows/System32/config/SYSTEM  type=5 fmt=0 seq1=390 seq2=389 cz=34C8C4E9
   found SAM  /tmp/win/Windows/System32/config/SAM  type=5 fmt=0 seq1=28 seq2=28 cz=2CD3BB0D
   ...
```

---

### How to use `scan`

#### Option 1: Scan all devices (no arguments)

```bash
chntpw-ng scan
```

Output:
```
Scanning block devices and files for Windows registry hives...

  found SYSTEM  /tmp/win/Windows/System32/config/SYSTEM  type=5 fmt=0 seq1=390 seq2=389 cz=34C8C4E9
  found SAM  /tmp/win/Windows/System32/config/SAM  type=5 fmt=0 seq1=28 seq2=28 cz=2CD3BB0D
  found SECURITY  /tmp/win/Windows/System32/config/SECURITY  type=5 fmt=0 seq1=117 seq2=116 cz=2CD8DEC0
  found SOFTWARE  /tmp/win/Windows/System32/config/SOFTWARE  type=5 fmt=0 seq1=801 seq2=800 cz=32C91305
  found DEFAULT  /tmp/win/Windows/System32/config/DEFAULT  type=5 fmt=0 seq1=36 seq2=35 cz=2CF9E171

Scan complete.
```

---

### 2. Scan a specific Windows root

```bash
chntpw-ng scan /mnt/windows
```

This scans only the Windows directory and its subdirectories for hive files.

---

### 3. Scan a specific path (if you know where the hives are)

```bash
chntpw-ng scan /mnt/windows/Windows/System32/config
```

---

## 🔧 Technical Details

### 1. How `scan` finds hives

The `scan_partition()` function:

1. Tries to open the device/file as a hive
2. Reads the first 0x2000 bytes (0x2000 = 8192 bytes)
2. Checks for `hbin` magic at offset 0x1000
3. Validates:
   - Header checksum (XOR of 0x000..0x1FB)
   - Primary/secondary sequence numbers (non-zero)
   - Hive type (0x01, 0.02, 0.03)
4. If valid, prints the hive details

---

### 2. How the `scan` command parses block devices

The `cmd_scan()` function:

1. Reads `/proc/partitions` to get all partition names
2. For each partition, tries `scan_partition(dev, NULL)`
3. Also scans known USB/NVMe paths:
   - `/dev/sda1`, `/dev/sda2`, etc.
   - `/dev/sdb1`, `/dev/sdb2`, etc.
   - `/dev/nvme0n1p1`, `/dev/nvme1n1p1`
4. For each partition, calls `scan_partition()` which:
   - Tries to open the device as a hive
   - If successful, prints the hive details

---

### 2.3. How `scan` finds hives under a root path

If a `root` path is given (e.g., `/mnt/windows`), the `cmd_scan()` function:

1. Scans `/mnt/windows/Windows/System32/config/` for files named:
   - `SYSTEM`
   - `SAM`
   - `SECURITY`
   - `SOFTWARE`
   - `DEFAULT`
2. For each file, tries to open it as a hive
3. If successful, prints the hive details with path

---

## 🛠️ Technical Notes

### 1. How `chntpw-ng` parses the REGF format

The `hive.c` file contains a **state machine** that parses the hive:

1. Reads the 0x1000-byte header
2. Validates the magic number at 0x1000 (`hbin`)
3. Reads the header fields (primary/secondary sequence, checksum, etc.)
4. Reads hbin blocks starting at 0x1000
5. For each hbin, parses cells (8-byte-aligned) and processes them

The parser is **tolerant** — it skips unknown cells and continues.

---

### 1.3. How `chntpw-ng` allocates new cells

In `hive.c`, the `alloc_cell()` function:

1. Searches for a free cell of sufficient size
2. If none found, allocates a new hbin block (0x1000 bytes)
3. Initializes the new hbin with:
   - `CELL_HBIN` magic
   - Cell count
   - Free size
   - Timestamp
   - XOR-32 checksum
4. Returns the new cell offset

This ensures **no in-place growth** — all cell modifications go through allocation.

---

### 1.6. How `chntpw-ng` handles dirty headers

The `hive_commit()` function (in `hive.c`) checks:

```c
if (!h->header_clean) {
    fprintf(stderr, "Error: hive header is dirty (seq1=%u seq2=%u, checksum 0x%08X vs 0x%08X); "
            "refusing to modify until the hive is clean.\n");
    return -1;
}
```

`h->header_clean` is set to `true` only if:
- `hd->primary_sequence == hd->secondary_sequence`
- `hd->checksum == hd->computed_checksum`

If either condition fails, `chntpw-ng` refuses to write and prints a clear error.

---

## 📌 Summary

chntpw-ng is a **safe**, **spec-accurate**, and **secure** tool for Windows password recovery.
It uses:

* **REGF parsing** with safe cell allocation
* **Boot key derivation** from `SYSTEM` hive
- **AES-128-CBC + DES** for NTLM hash recovery
- **Dry-run by default** with `.bak` backup
- `scan` command to auto-detect hives on any system

This makes it the most reliable tool for offline Windows password recovery.

---

## 📌 Summary of Key Features

| Feature | Description |
|--------|------------|
| **Safe cell allocation** | Never grows cells in place; allocates new cells or hbins when needed |
| **Boot key derivation** | Derives boot key from `SYSTEM` hive LSA class names |
| **AES-128-CBC + DES** | Supports Windows 10/11 `SAM_HASH_AES` rev 2 and legacy `SAM_HASH` rev 1 |
| **Dry-run by default** | No changes made until `--write` is specified |
| **Automatic `.bak` backup** | Created before any write operation |
| `scan` command | Auto-detects hives on block devices and files |
| **Dry-run mode** | `--write` required to apply changes |
| **Dry-run mode** | `--write` required to apply changes |
| **No external dependencies** | Pure C, no external libraries |
| **Pure C** | No external dependencies |

---

## 📚 References

* Microsoft Registry Format (REGF) specification
* Microsoft Windows SAM Hive Format (internal documentation)
* Microsoft LSA Class Names (JD, Skew1, GBG, Data)
- [Microsoft Registry Format Specification](https://learn.microsoft.com/en-us/windows/win32/debug/registry-format)

---

**© 2026 chntpw-ng project. Licensed under GPL-3.0-or-later.**