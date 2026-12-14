# Evaluation lab

The lab measures how well Waregone detects malware and recovers files.
It runs samples only inside a virtual machine (VM).
The VM has no network. The default sample set is harmless.

## Safety rules

> **WARNING:** Real malware can destroy data and can spread through a network.
> Run it only in the lab VM. Do not run it on the host.

1. The VM has no network card. It has no shared folder. It has no clipboard.
2. The host never runs a sample. The host never unpacks a sample.
3. Samples go into the VM on a read-only ISO.
4. Results come back on a separate results disk. The host reads one file from it after the VM is off.
5. The host reverts the VM to the snapshot `clean` before and after each run.
6. Real malware needs your explicit approval and the review checklist below.

## What is in the lab

| Part | File |
|---|---|
| VM definition (no NIC) | `lab/host/vm.xml.template` |
| Isolation check | `lab/host/check_isolation.py`, `lab/host/check-isolation.sh` |
| Create the VM | `lab/host/create-vm.sh`, `lab/host/make-snapshot.sh` |
| Benign sample set | `lab/host/make_benign_set.py` |
| Hash and stage samples | `lab/host/stage_samples.py` |
| Build the sample ISO | `lab/host/build-samples-iso.sh` |
| Results disk | `lab/host/new-results-disk.sh`, `lab/host/read-results.sh` |
| One full run | `lab/host/run-session.sh` |
| Report | `lab/host/report.py` |
| Guest runner, Linux | `lab/guest/run_lab.py` |
| Guest runner, Windows | `lab/guest/run-lab.ps1` |
| Harmless fake ransomware | `lab/guest/fake-ransom.sh`, `lab/guest/fake-ransom.ps1` |

## How the isolation works

| Risk | Control |
|---|---|
| Network | The VM XML has no `<interface>`. The checker fails if one exists. The guest runner stops if the guest sees a network adapter. |
| Shared folder | The XML has no `<filesystem>`. The checker fails if one exists. |
| Clipboard, drag and drop | The VM uses VNC on 127.0.0.1. It has no `<channel>` device. The checker fails on SPICE unless clipboard and file transfer are off. |
| USB or PCI passthrough | The checker fails on `<hostdev>` and `<redirdev>`. |
| Samples into the VM | One ISO. The ISO is a CD-ROM with `<readonly/>`. |
| Results out of the VM | One raw FAT32 image. It is a new image for each run. The host reads it with `mcopy`. The host does not mount it. |
| Dirty VM | The VM reverts to the snapshot `clean` before and after each run. |
| VM that does not stop | The host runs `virsh destroy` after `LAB_TIMEOUT_SEC` seconds. |

The results disk is writable by the guest. Treat its content as untrusted.
`report.py` only parses JSON. It limits sizes and escapes text.

## Step 1: Prepare the host

You need: `virsh`, `qemu-img`, `xorriso`, `mkfs.vfat`, `mtools` and `7z`. Python 3.10 or newer.
You need a Waregone build for each guest:
`wg` and `wg-agent` for Linux, `wg.exe` and `wg-agent.exe` for Windows.

1. Copy the settings: `cp lab/host/lab.conf.example lab/host/lab.conf`.
2. Edit `lab/host/lab.conf`.
3. Make sure the libvirt QEMU user can read `LAB_DIR`.
   A folder in `/var/lib/libvirt/images` always works.
   You can also give access with an ACL on your own folder. This needs root.

## Step 2: Make the benign sample set

1. Run: `python -I lab/host/make_benign_set.py --out ~/waregone-lab/samples`
2. Your antivirus program on the host can remove the EICAR files. This is normal.
3. Put the Waregone programs in a folder with this layout:
   `bin/linux/wg`, `bin/linux/wg-agent`, `bin/windows/wg.exe`, `bin/windows/wg-agent.exe`.
4. For a Windows guest with archives, put `7z.exe` in a folder. Use it with `--extra-bin`.

## Step 3: Build the sample ISO

1. Run:
   `lab/host/build-samples-iso.sh --samples ~/waregone-lab/samples --bin ~/waregone-lab/bin --out ~/waregone-lab/samples.iso`
2. Read the list of SHA-256 hashes that the script prints. Keep it.
3. Add `--archive` to put each sample in a 7z archive with the password `infected`.
   Use `--archive` for all real samples.

## Step 4: Create the VM (needs your permission)

> **WARNING:** `create-vm.sh` changes your libvirt setup. Read the script first.

1. Run:
   `lab/host/create-vm.sh --samples-iso ~/waregone-lab/samples.iso --installer-iso /path/to/os.iso`
2. Open the VM with `virt-viewer` or a VNC client at `127.0.0.1`.
3. Install the guest OS. Do not add a network card.
   For Windows, use a local account. Do not use the online account step.
4. In the guest, give the runner the right to start at boot. This is optional.
   Without it, start the runner yourself (Step 6).
5. Shut the guest down.
6. Run: `lab/host/make-snapshot.sh`
7. Run: `lab/host/check-isolation.sh`. It must print `isolation check passed`.

## Step 5: Run a session

1. Run: `lab/host/run-session.sh`
2. The script checks isolation. It reverts to `clean`. It makes a new results disk. It starts the VM.
3. If the runner does not start by itself, start it in the VM window:
   - Linux: `sudo python3 -I /mnt/wglab/guest/run_lab.py --poweroff`
     (mount the ISO first if needed: `sudo mount -o ro /dev/disk/by-label/WGLAB /mnt/wglab`)
   - Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File D:\guest\run-lab.ps1 -PowerOff`
4. Wait. The guest powers off when it is done.
5. The script reads `results.json`, reverts the VM and writes a report in `LAB_DIR`.

You can run the parts by hand. Use `read-results.sh` and `report.py`:
`python -I lab/host/report.py results.json -o report.md`

## What the runner does

1. It stops if the guest has a network adapter.
2. It copies `wg` and `wg-agent` from the ISO to a work folder.
3. It checks the SHA-256 hash of each sample against the manifest from the host.
4. It runs `wg scan --json --all` on each sample. It records verdict, score and scan time.
5. For each sample in the set `ransom`:
   1. It makes a bait folder with 40 files. It records the hash of each file.
   2. It starts `wg-agent run` on the bait folder with `--response kill`.
   3. It runs the sample with a time limit (default 60 seconds).
   4. It reads the alerts from the agent. The first `mass_encryption` or `canary_touched` event counts as detected.
   5. It counts the files that changed or are missing. These are the lost files.
   6. If you give `--recover-cmd`, it runs that command. It counts the lost files that are back.
6. It writes `results.json` to the results disk.

### Recovery command

The recovery step is optional. Give a command with the words `{bait}` and `{out}`.
The runner replaces them with the bait folder and an empty output folder.
A lost file counts as recovered when it is back in the bait folder with the right hash.
It also counts when a file with the right hash is anywhere in the output folder.
Example for a guest that has the Python version of Waregone:
`--recover-cmd "waregone recover restore ... --out {out}"`.
See `docs/recovery.md` for the real commands.
Without a recovery command, the report shows the recovery rate as `n/a`.

## The report

| Measure | How it is counted |
|---|---|
| Detection rate (scan) | Samples in `malware` with verdict suspicious or malicious |
| Detection rate (guard) | Ransom samples with a guard alert |
| False positives | Samples in `clean` with verdict suspicious or malicious |
| Time to detect | Time from the start of the sample to the first guard alert |
| Files lost | Bait files that changed or vanished, over all bait files |
| Recovery rate | Recovered files, over the files that the guard runs lost |

## Sample sets

| Folder | Content | How the guest handles it |
|---|---|---|
| `malware` | Files that Waregone must flag | Scan only |
| `clean` | Files that Waregone must not flag | Scan only |
| `ransom` | Harmless simulators | Scan, then run on the bait folder |
| `ransom-real` | Real ransomware | Needs `--allow-real` on the host and `--real` in the guest |

The default set holds the EICAR test file, harmless clean files and the fake ransomware.
The fake ransomware changes only a folder that has the marker file `.wg-lab-testfolder`.
It overwrites the files with random bytes. It keeps no key.

## Where to get real samples

> **WARNING:** Do not download samples without your explicit approval.
> Nothing in this repository downloads samples.

A researcher can ask for access to these sources. Each source has its own rules.

- MalwareBazaar (abuse.ch). Free account. Samples are in ZIP files with the password `infected`.
- VirusShare. Account needed.
- theZoo. Public repository of old, known malware.
- Vendor and CERT sharing groups.

Read the terms of each source. Check the law in your country.
Download on a different computer. Never download on the lab host.
Do not unpack the archives on the host. Put the archives in the `samples` folders as they are.
Use only the file names that the checker accepts (letters, digits, `.`, `-`, `_`).

## Review checklist before the first real sample

The user and Claude must both review each item. Write the date and the result next to it.

1. [ ] The user gave explicit approval for real samples.
2. [ ] The host is not the main computer. Or the user accepts the risk of a VM escape.
3. [ ] The host has a current backup. The backup is not connected.
4. [ ] The VM XML (`virsh dumpxml`) has no `<interface>`, `<filesystem>`, `<channel>`, `<hostdev>` or `<redirdev>`.
5. [ ] `lab/host/check-isolation.sh` passes on the real VM.
6. [ ] No virtual network in libvirt is connected to the VM. Run `virsh domiflist` and see an empty list.
7. [ ] The guest sees no network adapter. (`ip link` on Linux, `Get-NetAdapter` on Windows.)
8. [ ] The graphics type is VNC on 127.0.0.1. Or SPICE with clipboard and file transfer off.
9. [ ] The snapshot `clean` exists. A test revert worked.
10. [ ] The benign run worked from start to end. The report shows 100% for EICAR and the fake ransomware.
11. [ ] The results disk is a new image for each run. The host reads it only with `read-results.sh`.
12. [ ] The host and the guest hypervisor (QEMU, libvirt, kernel) have all security updates.
13. [ ] The host has no running service that reads the sample ISO or the results disk (no automount, no file indexer).
14. [ ] Samples are in `--archive` mode. The host did not unpack them.
15. [ ] The SHA-256 hash of each sample is written down. The hashes are in the report.
16. [ ] Anti-VM malware can detect the VM and stay silent. The user knows that a quiet sample is not proof of a clean sample.
17. [ ] The VM timeout is set. The user knows how to stop the VM by hand: `virsh destroy waregone-lab`.
18. [ ] The ISO was built with `--allow-real`. The guest uses `--real`. The user knows both flags.
19. [ ] After the run, the VM reverts to `clean`. The user does not copy any file out of the VM except `results.json`.
20. [ ] The user knows how to delete the images if something goes wrong.

## Limits

- A VM is not a perfect wall. A VM escape is rare, but it is possible.
- The runner measures the user-mode agent. It does not measure the kernel sensors.
- The bait folder is small (40 files). Real ransomware can act differently on a large disk.
- Time to detect depends on the speed of the VM.
- Some malware needs a network. It does nothing in this lab.
