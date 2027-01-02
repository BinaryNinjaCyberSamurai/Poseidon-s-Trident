"""Encrypt text and files with Fernet (AES-128-CBC plus HMAC-SHA256).

Use a random key when a program holds it, or a passphrase when a person does.
Passphrases go through scrypt, so guessing them is slow.

Command line::

    python encryption.py encrypt report.pdf
    python encryption.py decrypt report.pdf.trident
"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"TRIDENT1"
SALT_BYTES = 16
MIN_PASSPHRASE = 12


class EncryptionError(ValueError):
    """Encryption or decryption could not be done. Safe to show to people."""


def generate_key() -> bytes:
    """Return a new random Fernet key."""
    return Fernet.generate_key()


def encrypt_message(message: str, key: bytes) -> bytes:
    """Encrypt text with a Fernet key."""
    return Fernet(key).encrypt(message.encode("utf-8"))


def decrypt_message(token: bytes, key: bytes) -> str:
    """Decrypt text that :func:`encrypt_message` produced."""
    try:
        return Fernet(key).decrypt(token).decode("utf-8")
    except InvalidToken:
        raise EncryptionError("Wrong key, or the data was changed.") from None


def _key_from_passphrase(passphrase: str, salt: bytes) -> bytes:
    derived = Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(
        passphrase.encode("utf-8")
    )
    return base64.urlsafe_b64encode(derived)


def encrypt_bytes(data: bytes, passphrase: str) -> bytes:
    """Encrypt bytes with a passphrase. Every call gives a different result."""
    if len(passphrase) < MIN_PASSPHRASE:
        raise EncryptionError(
            f"Use a passphrase of at least {MIN_PASSPHRASE} characters."
        )
    salt = os.urandom(SALT_BYTES)
    return MAGIC + salt + Fernet(_key_from_passphrase(passphrase, salt)).encrypt(data)


def decrypt_bytes(blob: bytes, passphrase: str) -> bytes:
    """Undo :func:`encrypt_bytes`."""
    if not blob.startswith(MAGIC) or len(blob) <= len(MAGIC) + SALT_BYTES:
        raise EncryptionError("This wasn't encrypted by Trident, or it is incomplete.")
    salt = blob[len(MAGIC) : len(MAGIC) + SALT_BYTES]
    token = blob[len(MAGIC) + SALT_BYTES :]
    try:
        return Fernet(_key_from_passphrase(passphrase, salt)).decrypt(token)
    except InvalidToken:
        raise EncryptionError("Wrong passphrase, or the data was changed.") from None


def encrypt_text(text: str, passphrase: str) -> str:
    """Encrypt text into a string that is safe to paste into an email."""
    blob = encrypt_bytes(text.encode("utf-8"), passphrase)
    return base64.urlsafe_b64encode(blob).decode("ascii")


def decrypt_text(text: str, passphrase: str) -> str:
    """Undo :func:`encrypt_text`. Line breaks and spaces are ignored."""
    try:
        blob = base64.urlsafe_b64decode("".join(text.split()).encode("ascii"))
    except ValueError:
        raise EncryptionError(
            "This isn't text that Trident encrypted. Paste all of it."
        ) from None
    try:
        return decrypt_bytes(blob, passphrase).decode("utf-8")
    except UnicodeDecodeError:
        raise EncryptionError("This holds a file, not text. Decrypt it as a file.")


class Encryption:
    """Encrypt and decrypt text with one key kept in memory."""

    def __init__(self, key=None):
        self.key = key or generate_key()
        self.cipher_suite = Fernet(self.key)

    def encrypt(self, data):
        """Return ``data`` (text) as an encrypted token."""
        return self.cipher_suite.encrypt(data.encode())

    def decrypt(self, encrypted_data):
        """Return the original text."""
        return self.cipher_suite.decrypt(encrypted_data).decode()


def main(argv=None) -> int:
    """Run the command line tool."""
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file.")
    parser.add_argument("action", choices=["encrypt", "decrypt"])
    parser.add_argument("file", type=Path)
    parser.add_argument("-o", "--output", type=Path, help="where to write the result")
    args = parser.parse_args(argv)

    if args.output:
        output = args.output
    elif args.action == "encrypt":
        output = args.file.with_name(args.file.name + ".trident")
    elif args.file.suffix == ".trident":
        output = args.file.with_suffix("")
    else:
        output = args.file.with_name(args.file.name + ".decrypted")

    if output.exists():
        print(f"{output} already exists. Choose another name with -o.", file=sys.stderr)
        return 1
    passphrase = getpass.getpass("Passphrase: ")
    try:
        data = args.file.read_bytes()
        if args.action == "encrypt":
            if getpass.getpass("Repeat it: ") != passphrase:
                raise EncryptionError("The passphrases don't match.")
            result = encrypt_bytes(data, passphrase)
        else:
            result = decrypt_bytes(data, passphrase)
        output.write_bytes(result)
    except (EncryptionError, OSError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"Saved {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
