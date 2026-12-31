# Weaxor-Ransomware-Decryptor (roxdec)

Finder and decrypter for **Weaxor** (`.rox`) ransomware, the MSVC C++ "CyberFear" variant.
It scans a disk for encrypted files, recognises both footer layouts used by the malware,
and decrypts them once a key is available.

Weaxor encrypts the file content with ChaCha20 (per-file random key) and wraps that key
in a 172-byte footer with AES-CTR under `K1 = SHA-256(X25519(ephemeral private key, attacker public key))`.
`roxdec` implements the whole chain and validates a candidate key by checking that the
decrypted bytes really are SQL Server data pages (or another plausible file format).

## Features

- **`scan`** – walks folders and reports every `.rox` file with its footer details.
- **`auto`** – finds and decrypts every file it can with the supplied key material.
- **`try`** – tests a list of candidate keys against one file.
- **`info`** – prints the parsed footer of one file.
- **`k1`** – derives `K1` from an X25519 private key and a peer public key.
- **`selftest`** – builds a synthetic encrypted file in memory, decrypts it and verifies the result.
- Two footer layouts:
  - **inline** (mode 1): the 172-byte footer is the last 172 bytes of the file;
  - **headers dir** (mode 3): the file ends with a 4-byte magic and the footer is kept in
    `%ProgramData%\Headers\...` (`-h <dir>` to point at a copied directory).
- Streaming decryption (8 MB chunks), so multi-GB database files are fine.
- Single static binary, no dependencies (Go 1.21+).

## Build

```bash
go build -o roxdec.exe .
```

A Windows build is what the sample targets. The code is pure Go and should also build on
Linux/macOS (`go build -o roxdec .`).

## Usage

```text
roxdec scan  [roots...]                    [-h headersDir]
roxdec auto  <key> [roots...]              [-o outDir] [-h headersDir]
roxdec try   <candidates> <file.rox>       [-h headersDir]
roxdec info  <file.rox>                    [-h headersDir]
roxdec k1    <privkey> <peerPubHex>
roxdec selftest
```

Run it next to the encrypted files, or pass folders as arguments. With no roots given,
the current directory is scanned. Default output folder is `decrypted`.

### Where does the key come from?

`<key>` is any one of:

- a 64-hex string (32 bytes),
- a 32-byte raw file,
- a text file containing hex keys (e.g. a scan log or candidate list).

Each value is tried in three ways:

1. as the **attacker's X25519 private key** → `K1 = SHA256(X25519(value, victimPub))`
   (the footer's `+0x68` "victim ID" is the victim's ephemeral public key);
2. as the **victim's ephemeral private key** → `K1 = SHA256(X25519(value, attackerPub))`
   (the hard-coded attacker public key);
3. directly as the 32-byte **K1**.

The attacker's private key is the one needed in practice: pay/obtain it, then run:

```bash
roxdec.exe auto attacker_priv.bin C:\DATA -o C:\decrypted
```

`C:\DATA` can be replaced with any folder(s); add every root you need (for example
`C:\DATA C:\bck`). If a plaintext decryption key (`K1`) is found in a memory dump
instead, pass it directly with the same command.

### `try`

`try` checks a candidate list against the first 64 KB of a file. Every 64-hex token in the
file is used (`<candidates>` may be a log from the companion volume scanner). It prints
`HIT` lines for keys that produce plausible plaintext.

```bash
roxdec.exe try candidates.txt C:\DATA\V3MASLAK_Data.mdf.rox
```

### `scan` and `info`

`scan` never writes anything:

```text
[inline] C:\DATA\V3MASLAK_Data.mdf.rox
         size 4409393324 orig 4409393152 step 3 chunk 8388608 encChunks 175 victim 3a15e67d...e380d0
found 1 inline, 0 via headers dir, 0 without footer
```

`info` prints the decoded footer of a single file: magic, version, `step`, `chunkSize`,
wrapped key+nonce, wrap IV, victim public key, verification tag and the number of
encrypted chunks.

## File format reference

```
Footer (172 bytes, little-endian):
  0x00  u32  magic 0x41322112
  0x04  u32  version (6)
  0x08  u32  ...
  0x0c  u32  header length (0x28)
  0x10  u32  step: chunk i is encrypted iff i % step == 0 (3 for the sample)
  0x14  u32  chunk size (0x800000 = 8 MB)
  0x18  u32  ...
  0x1c  u32  full chunk count (floor(originalSize / chunkSize))
  0x24  u64  original size
  0x2c  44 B wrapped file key (32) + nonce (12), AES-CTR under K1 with the IV below
  0x58  16 B AES-CTR initial counter block (wrap IV)
  0x68  32 B victim public key (ephemeral X25519 public key)
  0x88  32 B verification tag = AES-ECB(victimPub, SHA-256(ciphertext chunks))
  0xa8  u32  end marker 0x13243344
```

### Encryption details (as implemented in the sample)

- Content cipher: **ChaCha20**, RFC 8439 layout: 32-byte key, 12-byte nonce, 32-bit
  counter starting at 0. The keystream is continuous across the encrypted chunks of one
  file (skipped chunks consume no keystream).
- Only the **first `floor(originalSize / chunkSize)`** chunks are processed (the trailing
  partial chunk stays plaintext). A chunk `i` is encrypted iff `i % step == 0`; the others
  are left untouched.
- The footer is produced in one of two ways:
  - **mode 1** – all 172 bytes are appended to the file, then it is renamed to `.rox`;
  - **mode 3** – only the 4-byte magic is written at EOF, the real footer is saved to
    `%ProgramData%\Headers\<hash>\<hash>`. `roxdec scan` parses those header files too
    (32-byte prefix, UTF-16 original path, 172-byte footer at the end).
- Per-file key/nonce wrap: `AES-CTR(K1, IV=footer+0x58)` over `key || nonce`.
- `K1 = SHA-256(X25519(ephemeral private key, attacker public key))`, with the attacker
  public key hard-coded in the sample:
  `624079679e9bdf3d74dd088ccad06bc3784b6483d7ba8ab5035a65841ac123e0`.

### Key-validation caveat

The `+0x88` verification tag is computed from the **ciphertext** and the victim public key
only, so it does **not** depend on the file key — a wrong key produces a matching tag too
(it only proves the encrypted blob was not altered). `roxdec` therefore validates a
candidate key by decrypting the first 64 KB and checking the decrypted structure, e.g.
SQL Server pages (`byte 0 == 1`, page id at `+32` equals the page index on ≥ 70 % of pages),
common file signatures, or zero/text statistics. Whether the tag check passed is reported
separately (`tag=true/false`).

## Limitations

- Decryption needs `K1` (or the attacker's X25519 private key). Without them this tool can
  identify and describe files, and test candidates, but cannot recover content.
- The ransomware encrypts only about two thirds of the chunks (every third 8 MB), so
  skipped parts of a file are already plaintext even before decryption.
- No attempt is made to repair SQL Server databases whose first 8 MB chunk is encrypted:
  write the decrypted file next to the original and repair/attach it there.

## Repository layout

```text
roxdec.go   source (single file)
go.mod      module definition (no external dependencies)
README.md
LICENSE
```

## Disclaimer

Provided for defensive forensics and ransomware recovery research. Tested against the
sample `svchost.nlFVR.exe` (SHA-256 `0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7`)
and a `V3MASLAK_Data.mdf.rox` victim file. Use at your own risk; always keep the original
`.rox` files unchanged.
