# Digital Forensics CTF – 20 challenges

Every challenge is generated with a **random flag**. A built-in solver checks that
each challenge can actually be solved from its handout files.
Requirements for the organiser: **Python 3.8+** (standard library only) and **git** (used by challenge 14).

## Quick start

```bash
./ctf.sh generate                  # build all 20 challenges + verify every flag
./ctf.sh flags                     # list all flags
./ctf.sh verify                    # re-check all flags (PASS/FAIL)
./ctf.sh check 7 'DFCTF{...}'      # check one submitted flag
./ctf.sh set-format 'HTB{%s}'      # change the flag format (rebuilds with new random flags)
./ctf.sh regen 12                  # new random flag for one challenge only
./ctf.sh package                   # dist/*.zip = player handouts, no solutions
```

On Windows, run it from Git Bash or WSL.

## Layout

```
ctf.sh / ctf.conf           control script + flag format
challenges/NN_level_name/
    description.txt         public: title, difficulty, points, story
    hints.txt               public: progressive hints (with suggested cost)
    files/                  public: the evidence to hand out
    solution.txt            PRIVATE: tools, hints, step-by-step solution, flag
flags.txt                   PRIVATE: all flags (num|level|points|folder|flag)
ALL_SOLUTIONS.txt           PRIVATE: every solution in one file
challenges.json             metadata for importing into a CTF platform
private/                    PRIVATE: flags.json + meta.json (passwords etc.)
generator/                  generator, shared libraries, solvers
```

**Give players only `dist/` (or `description.txt` + `files/`).**

## Challenges

| #  | Name                  | Level  | Pts | Technique                                   |
|----|-----------------------|--------|-----|---------------------------------------------|
| 01 | Meta Morph            | Easy   | 100 | PNG metadata, Base64                        |
| 02 | Broken Header         | Easy   | 100 | Repair magic bytes                          |
| 03 | Strings Attached      | Easy   | 100 | UTF-16LE strings, decoys                    |
| 04 | Log Hunter            | Easy   | 150 | Apache log analysis, URL decoding           |
| 05 | Matryoshka            | Easy   | 150 | 40 nested archives                          |
| 06 | Leaky Download        | Medium | 200 | HTTP object export + password reuse        |
| 07 | Tunnel Vision         | Medium | 250 | DNS exfiltration, Base32                    |
| 08 | Least Significant     | Medium | 250 | LSB steganography                           |
| 09 | History Lesson        | Medium | 200 | Chrome History SQLite                       |
| 10 | The Sound of Secrets  | Medium | 300 | Audio spectrogram                           |
| 11 | Deleted Memories      | Hard   | 350 | FAT12 deleted file + file slack             |
| 12 | Ghost Typist          | Hard   | 400 | USB keyboard capture                        |
| 13 | Cropped Out           | Hard   | 350 | PNG IHDR height / CRC brute force           |
| 14 | Git Gud               | Hard   | 400 | Dangling git objects                        |
| 15 | Twin Noise            | Hard   | 350 | XOR of two images                           |
| 16 | Locked Vault          | Insane | 500 | ZipCrypto known-plaintext (bkcrack)         |
| 17 | Invisible Ink         | Insane | 500 | USB mouse capture → drawing                 |
| 18 | Ping of Secrets       | Insane | 500 | ICMP exfiltration, reorder + XOR            |
| 19 | Chain Reaction        | Insane | 500 | Disk → FTP creds → zip → bit-plane stego    |
| 20 | Shattered             | Insane | 500 | Fragmented deleted file via backup FAT      |

Total: 6150 points.

Open-source tools used in the solutions: Wireshark/tshark, exiftool, binutils `strings`, xxd,
CyberChef, 7-Zip/unzip, zsteg, StegOnline, Sonic Visualiser, Audacity, sox, The Sleuth Kit,
Autopsy, PhotoRec, DB Browser for SQLite, pngcheck, git, bkcrack, Python (Pillow, numpy, matplotlib).
