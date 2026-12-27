# khazna

خزنة — شفّر ملفاتك بمفتاح معاك انت بس.

Encrypt any file in your browser. No upload, no account, no server. The password never leaves the tab, and the file you get back is a self-describing container that can be opened years later on any machine.

![Encrypting a file](screenshots/encrypt.png)

## Why this is not a toy

Most "encrypt your file" pages are a thin wrapper over `AES.encrypt(password)` with the password used directly as the key. That is wrong in three ways, and each one is handled here:

1. **The password is not the key.** A key is derived with PBKDF2-SHA256 at 600,000 iterations and a fresh 16-byte random salt per file. Two files encrypted with the same password produce completely different ciphertexts, so an attacker cannot tell that you encrypted the same document twice, and cannot precompute a table for your password.
2. **The password is not authenticated.** AES-GCM is authenticated encryption: every chunk carries a tag that fails if a single bit changes. Tamper with the file and it refuses to open, with a message that says the file was altered rather than handing you corrupted bytes.
3. **Nothing binds the file together.** A file is split into 1 MB chunks, and every chunk's IV and tag are bound to the header and to its own index through additional authenticated data. Swap two chunks of a valid file and decryption fails. Cut the end off and it fails. Append junk and it fails.

That last point is the one most implementations skip, and it is the reason the format carries a chunk index at all. There is a test for it: it builds a valid three-chunk file, swaps the first two, and asserts decryption refuses.

## The container

```
0   4   5        9        25        29        33                 41
|magic|ver|iterations|salt16|chunkSize|chunkCount|originalLength(8)| chunk 0 | chunk 1 | ...
```

Each chunk is `iv(12) | ciphertext(len + 16 byte tag)`. The magic is `KHZ1`, and the version byte means an old file can be recognised and refused rather than misread. The original length is stored so the last partial chunk comes back byte-exact.

The whole format is 41 bytes of header plus your data, and it is documented here rather than being an opaque blob, because a format nobody can read is a format nobody can trust.

## The app

![Wrong file, clear message](screenshots/decrypt-error.png)

- Drag a file in, type a password, get a `.khz` file back
- Switch to the decrypt tab, drop the `.khz` back in, get the original
- A strength meter that actually estimates: it catches famous passwords, keyboard walks, repeated characters and sequences, understands Arabic input, and shows an approximate bit strength
- Errors are specific and in Arabic: wrong password, file altered, not a khazna file, unsupported version, truncated, trailing data

## Tests

```bash
npm test
```

26 tests, no browser needed, because Node ships the same WebCrypto API the browser uses:

- Round trips, empty and long passwords, a 2.5 MB file split across three chunks
- Wrong password refused, tampered byte detected, truncated file refused, reordered chunks refused, non-container refused
- Two encryptions of the same input differ, and a fixed salt and IV reproduce the same output exactly
- Key derivation is deterministic per salt
- The strength estimator: famous passwords, Arabic keyboard walks, sequences, runs, character classes

## Limits, stated plainly

- **Forget the password and the file is gone.** There is no recovery, no backdoor, no hint. That is the point of the tool, and it is also the way to lose a file forever.
- PBKDF2 is not memory-hard. Argon2id would be better against GPU cracking, but it is not in WebCrypto and pulling a WASM build would make the app heavier than the problem needs. 600,000 PBKDF2 iterations is the current OWASP recommendation.
- The whole file is read into memory, so very large files (a gigabyte) will strain a phone.
- A strong password still protects nothing if the machine you decrypt on is compromised.

## License

MIT. See [LICENSE](LICENSE).
