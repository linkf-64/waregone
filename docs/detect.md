# Detect area

This document describes the detection features of Waregone.
Waregone never runs the files that it inspects. All analysis is static.

## 1. Install

1. Install the optional packages: `pip install -e ".[detect]"`.
2. Use Python 3.12 if `yara-python` has no wheel for your Python version.

The core works without these packages. Each package adds one feature.

| Package | Feature |
|---|---|
| `yara-python` | YARA rules |
| `pefile` | PE analysis |
| `pyelftools` | ELF analysis |
| `oletools` | Office macro analysis |

## 2. File kinds and false-positive control

Waregone sorts each file into a kind. It reads the first bytes and the extension.
Script patterns apply only where they make sense.

| Kind | Examples | Script patterns | YARA weight |
|---|---|---|---|
| script | .ps1 .bat .cmd .vbs .js .hta .sh, shell shebang | full | full |
| text | .txt, text without extension | half | half |
| source | .py .md .json .yar .html | one fifth | one fifth |
| skip | .pyc, images, audio, fonts | none | one fifth |
| pe, elf | executables | half (PE only) | full |
| ole, zip, pdf, binary | Office files, archives | none | full |

Rules for the weights:

- Points from reduced weights in text, source and skip files stay below the "suspicious" level.
- A known-bad hash always counts in full.
- A YARA rule counts in full when its `meta` has `full_context = "any"`.
- Use `full_context = "text,script"` to give full weight in some kinds only.
- The EICAR rule and the ransom-note rule use this setting.
- The reason text shows `(reduced: <kind> file)` when a weight was reduced.

## 3. Allowlist

The file is `$WAREGONE_HOME/allowlist.txt`. The default `WAREGONE_HOME` is `~/.waregone`.

1. Write one entry on each line.
2. Write a SHA-256 hash (64 hex digits) to allow one exact file. A comment can follow.
3. Write a path pattern to allow paths. `*` also matches `/`.
4. A pattern without `/` matches the file name only.
5. Start a line with `#` for a comment.

An allowlisted file is clean. Its `details` has `allowlisted` set to `path` or `sha256`.

## 4. ELF and shell analysis

Waregone checks ELF files for these signs:

- UPX packing.
- Sections with high entropy.
- No section headers.
- Static and stripped files.
- `ptrace` anti-debug code.
- The string `/etc/ld.so.preload`.
- Libraries that export hook symbols and import `dlsym` (LD_PRELOAD hints).
- Cron and systemd persistence paths.
- Miner pool URLs (`stratum+tcp://`).
- Reverse shell strings (`/dev/tcp/`) and `socket`, `connect`, `dup2`, `execve` imports.

Shell scripts get extra checks:

- `curl ... | sh` droppers.
- `chmod +x` on files in `/tmp`.
- History wiping.
- Writes to `authorized_keys`.
- Reverse shells, miner URLs and cron or systemd installs.

## 5. PE analysis

Waregone adds these checks and data for PE files:

- The import hash (`details["imphash"]`). The reasons list shows it for flagged files.
- The Authenticode certificate table: `present (not verified)` or `absent`.
  Waregone does not verify the signature. A present table does not lower the score.
- An overlay with high entropy.
- A PE file inside the overlay or inside the resources.
- TLS callbacks.
- Sections that are writable and executable.
- Section names that are not standard.
- Very few imports together with high entropy. .NET files are excluded.

## 6. Archives and documents

Waregone reads ZIP files in memory. It never writes members to disk.
A member shows as `docs.zip!invoice.docm`. Nested archives show as `a.zip!b.zip!c.exe`.

Limits (class `ArchiveLimits`):

| Limit | Default |
|---|---|
| Nesting depth | 3 |
| Members per archive | 1000 |
| Total bytes read | 256 MB |
| One member | 64 MB |
| Compression ratio | 200 to 1 (for members over 1 MB) |

Waregone also reports:

- Encrypted members, which it cannot read.
- Member names with path traversal.
- OOXML files with `vbaProject.bin`.
- Macros in files with a macro-free extension (.docx).
- Remote template injection (`attachedTemplate` with an http target).
- Macros in OLE files. Waregone uses `oletools` for auto-run and suspicious keywords.
  Without `oletools`, it only reports possible macros.

The archive finding gets the score of its worst member.
`details["members_flagged"]` lists the members.

## 7. ClamAV (optional)

Waregone can use ClamAV as an extra engine. It does not bundle ClamAV.

1. Waregone looks for the clamd socket (`CLAMD_SOCKET` or a standard path).
2. Then it looks for `clamdscan`.
3. `clamscan` is used only with `--clamav`. It is slow, because it loads the database for each file.

Options:

- `Scanner(clamav=None)`: use a daemon if one exists (default).
- `Scanner(clamav=True)`: also allow `clamscan`.
- `Scanner(clamav=False)`: off.
- `scan --clamav` and `scan --no-clamav` set the same choices.

A ClamAV hit adds 80 points. The names go in `engine_hits["clamav"]`.
Waregone sends file content only to a local ClamAV program or to the local socket.

## 8. Signature updates

Run `waregone update`. Waregone downloads to `$WAREGONE_HOME/signatures/`:

- `hashes.txt`. New hashes merge with old ones.
- `rules/`. Each `.yar` file must compile alone. Files that fail are dropped and reported.

The scanner loads the bundled signatures and this folder.
Rule files without a `score` get 40 points when they match.
The update replaces files in an atomic way. If all downloads fail, old data stays.
The JSON field `outcome` shows `success`, `partial` or `failed`.
A failed update returns exit code 1 even if old signatures exist. A partial update returns 0 and lists the errors.

Sources are strings. Use `--source` more than once, or write one source on each line in
`$WAREGONE_HOME/sources.txt`.

| Source form | Meaning |
|---|---|
| `hashes:URL` | Text or CSV. Waregone takes the first SHA-256 on each line. |
| `yara-zip:URL` | A zip with `.yar` or `.yara` files. |
| `yara:URL` | One rule file. |

A URL can contain `{ENV_NAME}`. Waregone replaces it with the variable value.
Waregone skips a source when the variable is missing. It never prints the value.

Default sources (UNVERIFIED):

- MalwareBazaar export from abuse.ch. The abuse.ch page says a free Auth-Key is needed.
  Set `WAREGONE_ABUSECH_KEY`. The URL path and the file layout are not verified.
- YARA Forge "core" package from its GitHub releases.
  The asset name is not verified. The repository says the licence is GPL-3.0.
  The included rules have their own licences. Check them before you share the rules.

Change the sources if a URL does not work.

## 9. VirusTotal (optional)

1. Set the environment variable `WAREGONE_VT_API_KEY`.
2. Run `waregone scan --vt <path>`.

Rules:

- Waregone sends only the SHA-256, in the request URL. It never sends the file.
- Waregone asks only for files that are already suspicious or malicious.
- The default rate is 4 requests each minute. Change it with `WAREGONE_VT_RATE`.
  The value 4 is the documented free-tier limit; this is not verified here.
- Results are cached in `$WAREGONE_HOME/vt_cache.json`. Found hashes stay 7 days. Unknown hashes stay 1 day.
- After an error (bad key, quota), Waregone stops all lookups for the run.
- 3 or more engines add 80 points. 1 or 2 engines add 25 points.

## 10. Speed and output

- Waregone hashes the entire file. By default, YARA and text checks use up to 64 MB.
  The text check uses blocks that overlap. For PE files it uses only the first 4 MB.
  Process monitor checks use the first 4 MB for PE and ELF files.
  `details.partial` lists incomplete checks and their causes.
- `--max-size-mb N` (default 64): larger files get no deep analysis.
- `--jobs N`: scan with N threads. Output order stays the same.
- `--exclude PATH`: skip a file or folder. Repeat the flag for more paths.
- `Finding` has two new fields: `engine_hits` (engine name to hit names) and `details`
  (kind, size, imphash, members, and more). Both have defaults.

## 11. Limits

- Static analysis finds known patterns. It does not replace a maintained antivirus.
- A packed or encrypted sample can hide its content.
- Encrypted archives cannot be inspected.
- The PE signature check only tests for a certificate table.
- Tests use synthetic samples and EICAR. No real malware is in the repository.
