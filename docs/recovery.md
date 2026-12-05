# Waregone recovery guide

This guide explains how to recover files after a ransomware attack.
It is written in Simplified Technical English.

## The truth first

Strong ransomware uses correct AES, RSA, ChaCha or Curve25519 encryption.
Nobody can decrypt such files without the key.
Waregone cannot do it. No other tool can do it.

Waregone does one thing: it tries every real recovery path that exists.
For many attacks, one of these paths gives back some or all of the data.
For some attacks, no path works. Waregone then says so.

## What can and cannot be recovered

| Situation | Can you recover the files? | Waregone command |
|---|---|---|
| A snapshot or shadow copy exists | Yes. You get the old version of the file. | `recover snapshots`, `recover restore` |
| An external or cloud backup exists | Yes. This is the best path. | (not a Waregone task) |
| The family has a public decryptor for your version or key | Maybe. Only for that family and version. | `recover plan` shows the sources |
| The malware used weak crypto (XOR, add, rotate, reused keystream) | Yes, if you have one original file. | `recover break` |
| Only the start of each file is encrypted | Partly. The intact part comes back. | `recover salvage` |
| Only some blocks of a large file are encrypted | Partly. The intact ranges come back. | `recover salvage` |
| The old file is deleted and not yet overwritten | Maybe. Carving can find it. | `recover carve` |
| Correct strong encryption, no key, no backup | No. | none |
| Files fully encrypted, no snapshot, no backup, no decryptor | No. Keep the files. A decryptor can appear later. | none |

## Warnings

WARNING: Stop using the affected disk now. Each write can overwrite deleted files.

WARNING: Make an image of the disk before you do anything else.
Do all later work on the image, not on the disk.

WARNING: Never write recovery output to the disk you recover from.
Use a different disk. Waregone refuses some of these cases, but not all.

WARNING: Do not run a decryptor on your only copy of the files.
Work on copies. A faulty or wrong decryptor can damage files.

CAUTION: Waregone never changes the encrypted files.
All output goes to the folder that you give with `--out`.

CAUTION: Waregone never runs the files it reads. It never downloads or runs decryptors.

## Step 1: Make a plan

1. Isolate the machine from the network.
2. Do not pay the ransom.
3. Copy the encrypted files to a safe disk, or make a disk image.
4. Run the plan command on the folder of encrypted files:

   ```
   waregone recover plan /path/to/encrypted --json
   ```

5. Read the ordered steps in the output.

The plan names the likely family, the snapshots, the files with intact parts,
a hint about weak crypto, and the decryptor sources.
The family name is a guess from extensions and ransom notes.
Confirm it with ID Ransomware: https://id-ransomware.malwarehunterteam.com/
Look for decryptors at No More Ransom: https://www.nomoreransom.org/en/decryption-tools.html

Some families in the database have `verified: false`.
For these, a detail (extension or note name) is not confirmed.
Treat such a match as a weak hint.

## Step 2: Check snapshots

Snapshot commands only list and read. They never create, mount or delete anything.

1. List the snapshots for a path:

   ```
   waregone recover snapshots /home/me
   ```

2. Copy a file or folder out of a snapshot:

   ```
   waregone recover restore snapper:12 Documents/report.docx --path /home/me --out /mnt/safe/restore
   ```

Supported sources:

| Source | How Waregone finds it |
|---|---|
| Windows Volume Shadow Copy | PowerShell `Get-CimInstance Win32_ShadowCopy`, then `vssadmin list shadows` |
| Btrfs | `btrfs subvolume list -s` |
| Snapper | `.snapshots/N/snapshot` folders |
| Timeshift | Snapshot folders under `timeshift/snapshots` |
| ZFS | `.zfs/snapshot` folders |
| LVM | `lvs` (snapshot volumes) |

Notes:

- Windows needs admin rights to list shadow copies.
- Many ransomware families delete shadow copies. An empty list is common.
- An LVM snapshot must be mounted read-only by you. Waregone does not mount anything.
- A Btrfs snapshot must be reachable on the file system. Mount the top-level subvolume read-only if needed.
- The `REL_PATH` is relative to the snapshot root, not to your home folder.

## Step 3: Test for weak crypto

This test needs one original file and its encrypted version.
Get the original from an email attachment, a download or an old backup.

1. Run the test:

   ```
   waregone recover break original.pdf original.pdf.locked
   ```

2. Read the result.
   Waregone tests: single-byte XOR, repeating-key XOR, byte add or subtract,
   bit rotation, XOR with a counter-like key, and header-only encryption.
3. If a method is found, decrypt a folder of other files:

   ```
   waregone recover break original.pdf original.pdf.locked --decrypt-dir /path/enc --ext .locked --out /mnt/safe/out
   ```

Waregone checks each output by file type (magic bytes).
It writes a file only if the check passes, or if the type is unknown and the method is confirmed.

If no method is found, Waregone says the data looks like strong encryption.
This is the expected result for modern ransomware.
A random pair never gives a false success.

### Keystream reuse

Some malware uses the same keystream (RC4, AES-CTR, ChaCha) for every file.
Then `original XOR encrypted` is the keystream. It decrypts other files.

Limits:

- One pair cannot prove reuse. Waregone treats the keystream as a guess.
- It uses the guess only with `--decrypt-dir`, and only keeps files that pass the file-type check.
- The keystream is as long as your original file. Bytes after that length stay encrypted.
- Waregone writes a longer file as `NAME.partial`. The end of the file is lost.
- If every file has its own key, all outputs fail the check. This is the normal case.

## Step 4: Salvage partly encrypted files

Many families encrypt only the start of a file, or only some blocks.
The rest is still the original.

1. Run salvage on a file or folder:

   ```
   waregone recover salvage /path/enc --out /mnt/safe/salvaged
   ```

2. Read the method, `recovered_bytes` and `total_bytes` for each file.
   `recovered_bytes` is the number of input bytes that were rescued.

What Waregone does for each type:

| Type | What you get |
|---|---|
| ZIP, DOCX, XLSX, PPTX | The central directory is near the end and often intact. Each member that passes its CRC-32 check is extracted into a `.members` folder. A new ZIP of these members is also written. The first members (for example `[Content_Types].xml`) are often lost, so the new file may not open as a document. The XML and media files are usable. |
| JPEG | If the start is intact, the top part of the image is saved. If the header is encrypted, complete embedded images (thumbnails) are carved. |
| PNG | Intact chunks are checked by CRC. A cut PNG is closed so some viewers can show the top rows. |
| SQLite | Intact B-tree pages are kept. The output has a new header. Run `sqlite3 FILE .recover` on it. |
| Text | Text regions are written with their offsets. UTF-16 is not found. |
| VM disks and other big files | A range report (JSON) with offsets. Add `--sparse-image` to write a sparse image of the non-encrypted ranges. |

Limits:

- Compressed data looks like encrypted data. The range report calls both "high entropy".
- A file that is fully encrypted gives `method: none`. Nothing can be done with it.
- A sparse image can use much disk space on some file systems.
- Files over 256 MiB get only the range report.
- Do not trust a sparse image as a whole. Use it only with tools that accept damaged images.

## Step 5: Carve deleted originals

Ransomware often writes an encrypted copy and deletes the original.
The old data can stay in unallocated space.

WARNING: Carve from a disk image, not from the live disk.
WARNING: The output folder must be on a different disk.

1. Make an image of the disk with a tool such as `ddrescue`.
2. Run carve on the image:

   ```
   waregone recover carve disk.img --out /mnt/other-disk/carved
   ```

Waregone carves JPEG, PNG, GIF, PDF and ZIP/OOXML files.
The image is opened read-only.

Limits:

- Only files stored in one piece are found. Fragmented files are cut or missed.
- You get no file names and no folders.
- An SSD with TRIM can erase deleted data fast. Then nothing is left.
- Open each carved file to check it. Waregone checks structure, not content.

## Python API

```python
from waregone.recovery import plan
from waregone.recovery.snapshots import list_snapshots, restore_from_snapshot
from waregone.recovery.salvage import salvage_file
from waregone.recovery.breakers import try_all
from waregone.recovery.carve import carve_image
from waregone.recovery.decryptors import recommend
```

`salvage_file(enc, None)` is a dry run. It writes nothing.

## Existing commands

- `waregone ransom-id DIR` identifies the family.
- `waregone xor-recover ORIGINAL ENCRYPTED` finds a repeating XOR key.

## What Waregone does not know

The family database and the decryptor catalog come from public knowledge and can be out of date.
Families change names and versions. Affiliates reuse code.
Always check No More Ransom and ID Ransomware for the current state.
A free decryptor works only for the families, versions and keys that its vendor lists.
