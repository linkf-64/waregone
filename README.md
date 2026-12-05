# Waregone (prototype)

A defensive toolkit that **finds malware on a computer** and **helps get your files back** after ransomware.
All analysis is static: Waregone never runs the files it inspects.

## What it does

| Command | Purpose |
|---|---|
| `scan <path> [--quarantine]` | Hash reputation + YARA rules + heuristics (double extensions, shadow-copy deletion, encoded PowerShell, suspicious PE imports, packing/entropy). Malicious files can be moved into a defanged quarantine vault. |
| `quarantine list / restore <id> / delete <id>` | Manage quarantined files. |
| `ransom-id <folder>` | Identify the ransomware family from encrypted file extensions and ransom notes, and point to the matching free decryptor (No More Ransom). |
| `xor-recover <original> <encrypted> --decrypt-dir <dir> --ext .locked` | For weak ransomware that uses repeating-key XOR: recover the key from one file you still have an original of, then decrypt the rest into a separate folder (verified by file headers). |
| `unpack <sample> [--out dir]` | Analyst helper: extracts URLs/IPs/registry keys, decodes base64 and PowerShell `-enc` blobs, brute-forces single-byte XOR, and unpacks UPX. |

## Honest limits
Strong modern ransomware (AES/RSA, ChaCha) **cannot be decrypted without the attacker's key**. Waregone recovers files only when the family is weak or its keys have been released. Otherwise: isolate the machine, keep the encrypted files, restore from backup, and check No More Ransom periodically.
This is a prototype, not a replacement for a maintained antivirus engine.

## Install and run
```bash
pip install -e ".[full,dev]"     # yara-python + pefile are optional but recommended
python -m waregone scan ~/Downloads
python -m waregone scan C:\Users\me\Downloads --quarantine
python -m waregone ransom-id D:\encrypted_files
pytest -q
```
`scan` exits with code 1 when threats are found (handy for scripts).

## Extending
* Add hashes to `signatures/hashes.txt` (e.g. from MalwareBazaar).
* Drop more `.yar` files into `signatures/rules/` (each rule can set `meta: score = N`).
* Add families to `FAMILIES` in `waregone/ransomware.py`.

## Ideas for v0.2
Real-time folder watching, a desktop GUI, automatic signature updates, a VirusTotal hash lookup (with your own API key), and a canary-file ransomware tripwire.
