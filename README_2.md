# File Protection Utility

Encrypts a file with a password and restores it when needed. It uses the `cryptography` library; no custom encryption algorithm.

## How it works

1. A random 16-byte salt is generated for each encryption.
2. PBKDF2HMAC (SHA-256, 600,000 iterations) turns the password and salt into a 32-byte key.
3. Fernet encrypts the file and authenticates it, so changes are detected.
4. The output file is `[16-byte salt][Fernet token]`. The salt is not secret, but it is needed to derive the same key again.

On decryption the data is verified before any output file is created. A wrong password or damaged file raises `InvalidToken`, shows an error and writes nothing. Existing files are never overwritten. The password is typed at a hidden prompt and is never saved.

## How to run

```
pip install -r requirements.txt
python fileprotect.py encrypt samples/notes.txt
python fileprotect.py decrypt samples/notes.txt.enc -o restored_notes.txt
```

Use `-o` to choose the output name. Without it, encrypting adds `.enc` and decrypting removes it (and stops if that file already exists).

## Test and hash comparison

Run `python test.py`. It tests a text file and an image, including a wrong password.

```
notes.txt
  original : 07b995b70683c38776598f1660b075b7027f17358c72230ef60e1cb01a66ded6
  decrypted: 07b995b70683c38776598f1660b075b7027f17358c72230ef60e1cb01a66ded6
  PASS
picture.png
  original : 22a8a1a902c7283843bdaf0e184448c9137bc2adb8b7c1252a5792a84ff2fe14
  decrypted: 22a8a1a902c7283843bdaf0e184448c9137bc2adb8b7c1252a5792a84ff2fe14
  PASS
All tests passed.
```

To compare hashes yourself:

- Linux: `sha256sum samples/notes.txt restored_notes.txt`
- macOS: `shasum -a 256 samples/notes.txt restored_notes.txt`
- Windows PowerShell: `Get-FileHash samples/notes.txt, restored_notes.txt`

## Limitations

- The whole file is read into memory, so it is not suited to very large files.
- Security depends on password strength. A forgotten password cannot be recovered.
- The original file is not deleted after encryption.
