# chntpw-ng — Beginner's Guide (Wiki v1)

Welcome! This guide is for people who are new to offline Windows password
reset and registry editing. No prior experience with Linux, Windows registry
hives, or command-line tools is required.

---

## 🎯 What is chntpw-ng?

chntpw-ng is a tool that lets you edit Windows user accounts **while Windows
is not running**. It reads the Windows password database (called the SAM
hive) from your hard drive and lets you:

* See all user accounts on a Windows PC
* Reset a forgotten password to blank (empty)
* Set a new password of your choice
* Unlock accounts that are disabled or locked out

It works on Windows 8, 10, 11, and also Windows XP.

---

## ⚠️ Important: Read this first!

chntpw-ng is powerful. Before you use it:

1. **Only use it on computers you own** or have written permission to test.
   Resetting passwords on someone else's computer without permission is illegal.
2. **Back up your hive files** before writing changes. The tool makes a `.bak`
   copy automatically, but it's smart to keep your own backup too.
3. Offline password reset can break some encrypted files (EFS) and saved
   website passwords tied to the old Windows password.

---

## 📋 Step 1: Get the tool installed

You need a Linux computer (like Ubuntu 26.10) to run chntpw-ng. You do **not**
need to boot from USB or resize partitions.

### Install from GitHub Release (easiest)

1. Go to: https://github.com/antoniosdimidgamedev/chntpw-ng/releases/tag/v1.1.2
2. Download `chntpw-ng_1.1.2_amd64.deb`
3. Open a terminal and run:
   ```bash
   sudo apt install ./Downloads/chntpw-ng_1.1.2_amd64.deb
   ```

### Or build from source (if you have the source code)

```bash
cd /path/to/chntpw-ng
make clean
dpkg-buildpackage -us -uc -b
sudo apt install ../chntpw-ng_1.1.2_amd64.deb
```

### Check it's installed

```bash
chntpw-ng --version
# Should print: chntpw-ng 1.1.2
```

---

## 📂 Step 2: Find and copy your Windows hive files

chntpw-ng works on files copied from your Windows drive. You do **not** need
to modify Windows while it's running.

### If Windows XP/10/11 is on another drive you can mount

1. Boot into Ubuntu
2. Connect the Windows drive (internally or via USB enclosure)
3. Open a terminal
4. Find your Windows partition:
   ```bash
   sudo fdisk -l
   ```
   Look for a large NTFS partition (often `/dev/sda1`, `/dev/sdb1`, etc.)
5. Mount it read-only:
   ```bash
   sudo mkdir /mnt/windows
   sudo mount -o ro /dev/sda1 /mnt/windows
   # Replace /dev/sda1 with your actual partition
   ```
6. Copy the hive files:
   ```bash
   cp /mnt/windows/Windows/System32/config/SAM ~/
   cp /mnt/windows/Windows/System32/config/SYSTEM ~/
   sudo umount /mnt/windows
   ```

You now have `SAM` and `SYSTEM` files in your home folder.

---

## 🔍 Step 3: See your Windows users

This is **safe** — it only reads, it does not change anything:

```bash
chntpw-ng list ~/SAM
```

You'll see something like:

```
RID        Username                     Disabled  Locked   HasPW  ACB
-----------------------------------------------------------------------
0x000001F4  Administrator                true      false    yes    0x0211
0x000003E8  john                         false     false    yes    0x0010
0x000001F5  Guest                        true      false    yes    0x0215
```

* **Disabled = true** means the account is turned off
* **Locked = true** means too many bad passwords locked it out
* **HasPW = yes** means there's a password set

---

## 🔧 Step 4: Reset a password

### Option A: Dry-run first (safe — nothing changes)

```bash
chntpw-ng reset ~/SAM --user Administrator --unlock
```

This tells you what **would** happen but doesn't change anything yet. Look for
the line:

```
DRY-RUN (no changes made): ...
```

### Option B: Apply for real

```bash
chntpw-ng reset ~/SAM --user Administrator --unlock --write
```

This:
* Sets the password to blank (empty)
* Unlocks the account if it was locked
* Creates a `SAM.bak` backup automatically

### Option C: Set a specific password

```bash
chntpw-ng reset ~/SAM --user john --password 'MyNewPass123!' --write --system ~/SYSTEM
```

The `--system ~/SYSTEM` part tells the tool where to find the SYSTEM hive so
it can create a valid encrypted password hash.

---

## 🔓 Step 5: Unlock a locked account (without changing password)

If an account is locked out but you know the password:

```bash
chntpw-ng unlock ~/SAM --user john --write
```

This clears the lockout and bad-password count.

---

## 🆘 Troubleshooting

| Problem | Solution |
|---------|----------|
| `User 'X' not found` | Try the RID instead of the name: `--user 0x3E8` or `--user 1000` |
| `No Windows config hives found` | Make sure you mounted the right partition and copied SAM/SYSTEM |
| `Error: hive header is dirty` | You can still read, but writes are refused. Copy the hive again from a clean Windows shutdown |
| `Error: cannot load hive` | Make sure the path to SAM is correct |

---

## 🎉 Example: Full workflow

```bash
# 1. Copy hives from Windows drive (mounted at /mnt/windows)
cp /mnt/windows/Windows/System32/config/SAM ~/
cp /mnt/windows/Windows/System32/config/SYSTEM ~/

# 2. List users
chntpw-ng list ~/SAM

# 3. Reset Administrator to blank + unlock
chntpw-ng reset ~/SAM --user Administrator --unlock --write --system ~/SYSTEM

# 4. Done! Boot back into Windows. Administrator now has no password.
```

---

## 📖 Need more help?

* `chntpw-ng --help` — quick command reference
* `man chntpw-ng` — full manual page
* **Wiki v2** (Advanced): `docs/WIKI-v2-Advanced.md` — for technical details and how the crypto works

---

**Remember:** This tool is for recovering access to your own computers. Use responsibly!
