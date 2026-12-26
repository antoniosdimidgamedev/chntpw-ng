# chntpw-ng — Next generation offline Windows SAM/registry editor

A standalone, dependency-free **C** reimplementation of the classic **chntpw**
offline NT password editor, tuned for Windows 8/10/11 (also works on Windows XP).

[![Star History](https://starchart.cc/antoniosdimidgamedev/chntpw-ng.svg)](https://github.com/antoniosdimidgamedev/chntpw-ng/stargazers)

[![GitHub forks](https://img.shields.io/github/forks/antoniosdimidgamedev/chntpw-ng?style=social)](https://github.com/antoniosdimidgamedev/chntpw-ng/network/members)

[![GitHub stars](https://img.shields.io/github/stars/antoniosdimidgamedev/chntpw-ng?style=social)](https://github.com/antoniosdimidgamedev/chntpw-ng)

## What it does

* Enumerate local users in a Windows SAM hive (RID, username, ACB flags,
  disabled/locked state, full name)
* Show account details and hex-dump a user's F block
* **Reset a user's password** offline by writing a valid encrypted NTLM hash:
  * Windows 10/11 `SAM_HASH_AES` (revision 2, AES-128-CBC + DES/RC4-based SID obfuscation)
  * Legacy `SAM_HASH` (revision 1, RC4 + DES)
  * Blank password or a supplied password (`--password`)
* **Unlock** disabled / locked-out accounts without touching the password
* Auto-detect Windows config hives under a mounted Windows root

## Why "NG"

The original chntpw is a C program last released in 2014 and targets Windows
up to ~8.1/2012. chntpw-ng provides:

* a spec-accurate REGF hive parser and writer (hbin/signed-cell walk,
  `nk`/`vk`/`lh`/`lf`/`li`/`ri`, class names, inline value data)
* safe cell allocation — never grows a value cell in place; allocates a new
  cell or hbin and repoints `vk` when needed
* boot key derivation from the matching `SYSTEM` hive and `SAM\Domains\Account\F`
* REGF header sequence increment (`0x04`/`0x08`) and XOR-32 checksum
  recalculation (`0x1FC`) on writes; refuses hives with inconsistent headers
  to avoid a `0xc0000218` boot failure
* dry-run by default, with an automatic `*.bak` backup before any write
* no external library dependencies

## Building and installation

```bash
make
sudo make install              # installs /usr/local/bin/chntpw-ng + man page
```

### Debian/Ubuntu package (apt)

```bash
dpkg-buildpackage -us -uc -b
sudo apt install ../chntpw-ng_1.1.2_arm64.deb   # filename matches your arch
```

Or download from GitHub Releases:
https://github.com/antoniosdimidgamedev/chntpw-ng/releases/tag/v1.1.2

## Usage

```bash
# List users (safe, read-only)
chntpw-ng list /mnt/windows/Windows/System32/config/SAM

# Detail for one user (name or RID, decimal or 0x-hex)
chntpw-ng detail SAM --user Administrator
chntpw-ng detail SAM --user 0x3E8

# Probe (hex-dump) the F block
chntpw-ng probe SAM --user Administrator

# Dry-run password reset + unlock
chntpw-ng reset SAM --user Administrator --unlock --system SYSTEM

# Apply for real (creates SAM.bak first)
chntpw-ng reset SAM --user Administrator --unlock --write --system SYSTEM

# Set a specific password instead of blanking
chntpw-ng reset SAM --user 1000 --password 'S3cret!' --write --system SYSTEM

# Auto-detect Windows hives under a mounted Windows drive
chntpw-ng autodetect /mnt/windows

# Scan all block devices and USB disks for Windows hives
chntpw-ng scan /mnt/windows

# Show password status for a user
chntpw-ng show SAM --user Administrator --system ~/SYSTEM

If `--system` is omitted, the tool looks for a `SYSTEM` hive next to the SAM
hive. Non-ASCII usernames can always be addressed by RID.

See `man chntpw-ng` for full option documentation.

## Wiki

* **[Beginner's Guide (Wiki v1)](wiki/WIKI-v1-Beginners.md)** — step-by-step guide for first-time users
* **[Advanced Technical Guide (Wiki v2)](wiki/WIKI-v2-Advanced.md)** — internals, crypto, REGF parsing, boot key derivation

## License

This project is licensed under the **GPL-3.0-or-later** License.

See the [LICENSE](LICENSE) file for details.

## Security warning

This is a security/recovery tool. Use it only on systems you own or have
explicit written authorization to access. Offline password reset can destroy
DPAPI/EFS master-key secrets, BitLocker protectors and cached credentials
tied to the old password. Always back up hives before writing.

The original chntpw is (C) Petter Nordahl-Hagen (pogostick.net), GPL.
This reimplementation is GPL-3.0-or-later.
