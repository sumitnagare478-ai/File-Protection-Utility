#!/usr/bin/env python3
"""File Protection Utility: password-based file encryption with Fernet.

Encrypted file layout:  [16-byte random salt][Fernet token]
"""
import argparse
import base64
import getpass
import os
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600_000


def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password and salt into a Fernet key (URL-safe base64, 32 bytes)."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def write_new_file(path: Path, data: bytes) -> None:
    """Write data to a file that must not already exist."""
    f = open(path, "xb")  # 'x' refuses to overwrite
    try:
        with f:
            f.write(data)
    except BaseException:
        path.unlink(missing_ok=True)  # do not leave a partial file
        raise


def encrypt_file(source: Path, target: Path, password: str) -> None:
    data = source.read_bytes()
    salt = os.urandom(SALT_SIZE)  # new salt for every encryption
    token = Fernet(derive_key(password, salt)).encrypt(data)
    write_new_file(target, salt + token)


def decrypt_file(source: Path, target: Path, password: str) -> None:
    blob = source.read_bytes()
    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    # Fernet verifies integrity before returning any data. If this raises
    # InvalidToken, the line that creates the output file is never reached.
    data = Fernet(derive_key(password, salt)).decrypt(token)
    write_new_file(target, data)


def default_output(command: str, source: Path) -> Path:
    if command == "encrypt":
        return source.with_name(source.name + ".enc")
    if source.suffix == ".enc":
        return source.with_suffix("")
    return source.with_name(source.name + ".dec")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file with a password.")
    parser.add_argument("command", choices=["encrypt", "decrypt"])
    parser.add_argument("file", type=Path, help="input file")
    parser.add_argument("-o", "--output", type=Path, help="output file")
    args = parser.parse_args(argv)

    source = args.file
    target = args.output or default_output(args.command, source)

    if not source.is_file():
        print(f"Error: input file not found: {source}", file=sys.stderr)
        return 1
    if target.exists():
        print(f"Error: {target} already exists. Choose another name with -o.", file=sys.stderr)
        return 1

    # The password is typed at run time, hidden, and never stored.
    password = getpass.getpass("Password: ")
    if not password:
        print("Error: password cannot be empty.", file=sys.stderr)
        return 1
    if args.command == "encrypt" and getpass.getpass("Confirm password: ") != password:
        print("Error: passwords do not match.", file=sys.stderr)
        return 1

    try:
        if args.command == "encrypt":
            encrypt_file(source, target, password)
        else:
            decrypt_file(source, target, password)
    except InvalidToken:
        print("Error: wrong password, or the file is damaged or not encrypted "
              "by this tool. No output file was created.", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(f"Done: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
