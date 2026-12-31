# Weaxor analysis notes

Reverse engineering notes for the Weaxor sample analysed with `roxdec`.
These are the findings that the decoder implements; nothing here was observed at
runtime — the sample was never executed during analysis, all facts come from static
disassembly (IDA 9.2 and Ghidra 12.1.4 via REA).

## Sample

| | |
|---|---|
| File | `svchost.nlFVR.exe` |
| Size | 698,880 bytes |
| SHA-256 | `0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7` |
| Architecture | PE32+ x86-64, MSVC C++, unpacked, stripped (RTTI present) |
| C2 (POST) | `http://193.143.1.163/Ujdu8jjooue/biweax.php` |
| Second endpoint | `91.215.85.158:18322` (credential stealer module) |

The sample also contains an LSASS/RDP credential stealer (`meta::mimi` RTTI classes:
`LsassProcess`, `SekurLSA`, `MSTSC`, `TelemetryAdapter`).

## Key hierarchy

```
ephemeral_priv, ephemeral_pub  <- X25519 key pair generated per run (OS-seeded DRBG)
K1          = SHA-256(X25519(ephemeral_priv, attacker_pub))
file_key    = 32 random bytes per file
nonce       = 12 random bytes per file
wrapped     = AES-CTR(K1, IV) over file_key || nonce          (44 bytes in footer)
content     = ChaCha20(file_key, nonce) over selected chunks
```

- `attacker_pub` is hard-coded: `624079679e9bdf3d74dd088ccad06bc3784b6483d7ba8ab5035a65841ac123e0`.
- X25519 uses a micro-ecc port (standard Curve25519, base point 9, clamping
  `b[0] &= 0xF8`, `b[31] &= 0x7F`, `b[31] |= 0x40`).
- The ephemeral private key comes from a `CryptGenRandom`-seeded HMAC-SHA256 CTR-DRBG
  with NIST health tests; no weakness found.
- The victim's ephemeral public key is stored in the footer at `+0x68` and is the
  "Your key" value in `rox.txt` (TLV: `00 20 <32-byte pub> 04 ".rox"`).
- `K1` is never stored; it lives only in process memory. Recovering a victim file requires
  either the attacker's X25519 private key (compute `SHA256(X25519(attacker_priv, victim_pub))`)
  or the value of `K1` itself from a memory image.

## File format

Encryption is in place, 8 MB chunks. For chunk index `i`:

- encrypt iff `i % step == 0` (the sample uses `step = 3`, so every third chunk is encrypted);
- only the first `floor(original_size / chunk_size)` chunks are processed — the trailing
  partial chunk is left untouched and not hashed;
- the ChaCha20 stream is continuous across encrypted chunks of a file; skipped chunks do
  not advance the keystream;
- content cipher is standard RFC 8439 ChaCha20 (32-bit counter starting at 0, 12-byte nonce) —
  verified by running the sample's own functions under Unicorn and comparing with the
  reference implementation.

### Footer (172 bytes at EOF, little-endian)

| Offset | Size | Meaning |
|---|---|---|
| 0x00 | 4 | magic `0x41322112` (`12 21 32 41`) |
| 0x04 | 4 | version (6) |
| 0x08 | 4 | `1` |
| 0x0c | 4 | header length (`0x28`) |
| 0x10 | 4 | step (3) |
| 0x14 | 4 | chunk size (`0x800000`) |
| 0x18 | 4 | `0` |
| 0x1c | 4 | count of full chunks |
| 0x24 | 8 | original file size (64-bit, spans 0x24..0x2b) |
| 0x2c | 44 | wrapped file key (32) + nonce (12) |
| 0x58 | 16 | AES-CTR wrap IV |
| 0x68 | 32 | victim public key (ephemeral X25519 public key) |
| 0x88 | 32 | verification tag |
| 0xa8 | 4 | end marker `0x13243344` (`44 33 24 13`) |

### Verification tag

`tag = AES-ECB(key = victim_pub, data = SHA-256(ciphertext chunks at i % step == 0, full chunks only))`.

It is computed over the ciphertext, not the plaintext, and does not use the file key.
Consequence: the tag matches for *any* candidate key (it only verifies the encrypted data
was not changed). The decrypter therefore checks candidate keys against the decrypted
plaintext structure, not the tag.

### Two write modes

- **Mode 1 (inline):** all 172 bytes are appended at the end of the encrypted file and the
  file is renamed to `.rox`. Observed on `V3MASLAK_Data.mdf.rox` (4,409,393,324 bytes;
  body = 4,409,393,152 = original size; step 3; 525 full chunks, 175 encrypted;
  trailing plaintext 5,373,952 bytes).
- **Mode 3 (headers dir):** only the 4-byte magic is appended to the file; the real
  172-byte footer is stored under `%ProgramData%\Headers\<dir>\<file>`, where the header
  file contains a 32-byte prefix, the original path as UTF-16 and the footer at the end.
  The files in `Headers\` are deleted by the malware when it finishes successfully, so the
  folder is normally empty after a completed run.

## `rox.txt`

Semicolon-separated exfil file written to the victim:

```
<sha256 fingerprint>;<0020 + ephemeral pub + 042e726f78>;<external ip>;<internal ip>;
<hostname>;<user>;<os>;<locale>;<arch>;<cpu>/<ram>;<volumes...>
```

- First field: SHA-256 over four machine strings + a list, a fingerprint, not a key.
- Second field: the victim public key (`00 20` tag/len, 32 bytes, `04 2e726f78` = len 4 ".rox").
- The POST body to the C2 uses multipart fields; two of them are constant XOR-obfuscated
  strings (`WvcXmVVKP` = `iiMGnpFGm29HR5Emz29S`). No key material is sent.

## Other observations

- 860 plaintext UTF-16 strings; only two compile-time XOR-obfuscated strings exist
  (`89A72EF01` / `89A72EF02`, campaign tags), both decoded.
- Extension skip list includes `.ldf`, `.key`, `.exe`, `.sys`, `.lnk`, `.drv`, `.rom`
  (why SQL Server `.ldf` files survive); a second list (`.bak .trn .mdf .ndf .vhd .vhdx …`)
  is used for full encryption of backup files.
- Folder skip list includes `programdata`, `tor browser`, `mozilla`.
- No decrypt code exists in the sample; the attacker's decryptor is not included.

## Recovery of a victim MDF without a key

Since only every third 8 MB chunk is encrypted, about two thirds of `V3MASLAK_Data.mdf.rox`
is plaintext in place, including some catalog pages (table and column names), which is
enough to carve rows from those pages without the original schema. `roxdec` is not needed
for that; it is the complete decryptor when a key becomes available.
