#!/usr/bin/env python3
# ________________________________________________________________________________________________________________ #
#                                                                                                                  #
#      locker.py                                                                                                   #
#                                                                                                                  #
#      License: MIT License                                                                                        #
#                                                                                                                  #
#      Permission is hereby granted, free of charge, to any person obtaining a copy of this software and           #
#      associated documentation files (the "Software"), to deal in the Software without restriction, including     #
#      without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell     #
#      copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the    #
#      following conditions:                                                                                       #
#                                                                                                                  #
#      The above copyright notice and this permission notice shall be included in all copies or substantial        #
#      portions of the Software.                                                                                   #
#                                                                                                                  #
#      THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT       #
#      LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.         #
#      IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,     #
#      WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE         #
#      SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.                                                      #
#                                                                                                                  #
#      Security Disclaimer:                                                                                        #
#                                                                                                                  #
#      This software implements encryption and decryption for files and directories using password-based           #
#      cryptography. While care has been taken to use strong, well-known cryptographic primitives (Fernet, PBKDF2, #
#      scrypt), this software has NOT undergone formal security auditing or penetration testing.                   #
#                                                                                                                  #
#      Users are strongly advised to:                                                                              #
#       - Use strong, high-entropy passwords.                                                                      #
#       - Avoid encrypting extremely sensitive data without additional review.                                     #
#       - Understand that software security depends on the underlying libraries and Python environment.            #
#                                                                                                                  #
#      Dependencies:                                                                                               #
#       - Python 3.x                                                                                               #
#       - cryptography                                                                                             #
#       - rich                                                                                                     #
#                                                                                                                  #
# ________________________________________________________________________________________________________________ #

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, InvalidToken
from pathlib import Path
from getpass import getpass
from rich import print
import base64
import argparse
import sys
import os
import json
import tempfile
import shutil
import zipfile

PBKDF2_ITERATIONS = 390_000
SALT_SIZE = 16

def derive_key(password: str, salt: bytes, kdf_mode: str) -> bytes:
    if kdf_mode == "fast":
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
            backend=default_backend()
        )
    elif kdf_mode == "strong":
        kdf = Scrypt(
            salt=salt,
            length=32,
            n=2**14,
            r=8,
            p=1,
            backend=default_backend()
        )
    else:
        raise ValueError("Invalid KDF mode")
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def write_atomic(out_path: Path, data: bytes, inplace: bool, original_path: Path):
    if inplace:
        tmp = tempfile.NamedTemporaryFile(delete=False, dir=original_path.parent)
        try:
            tmp.write(data)
            tmp.close()
            shutil.move(tmp.name, original_path)
        finally:
            if os.path.exists(tmp.name):
                os.unlink(tmp.name)
    else:
        with open(out_path, 'wb') as f:
            f.write(data)

def zip_directory_to_bytes(dir_path: Path) -> bytes:
    with tempfile.TemporaryFile() as tmp_zip:
        with zipfile.ZipFile(tmp_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(dir_path):
                root_path = Path(root)
                for f in files:
                    file_path = root_path / f
                    arcname = file_path.relative_to(dir_path)
                    zf.write(file_path, arcname=arcname)
        tmp_zip.seek(0)
        return tmp_zip.read()

def extract_zip_bytes_to_dir(zip_bytes: bytes, target_dir: Path):
    with tempfile.TemporaryFile() as tmp_zip:
        tmp_zip.write(zip_bytes)
        tmp_zip.seek(0)
        with zipfile.ZipFile(tmp_zip, 'r') as zf:
            zf.extractall(target_dir)

def encrypt_file_or_dir(path: Path, password: str, compress: bool, inplace: bool, kdf_mode: str):
    if path.is_file():
        encrypt_file(path, password, compress=compress, inplace=inplace, kdf_mode=kdf_mode)
    elif path.is_dir():
        data = zip_directory_to_bytes(path)
        salt = os.urandom(SALT_SIZE)
        key = derive_key(password, salt, kdf_mode)
        fernet = Fernet(key)
        encrypted_data = fernet.encrypt(data)

        header = {"s": base64.b64encode(salt).decode(), "k": kdf_mode[0], "c": int(compress)}
        if kdf_mode == "fast":
            header["i"] = PBKDF2_ITERATIONS

        header_b64 = base64.b64encode(json.dumps(header, separators=(',', ':')).encode())
        payload = header_b64 + b'|' + encrypted_data

        out_path = path.parent / f"{path.name}.zip.enc"
        write_atomic(out_path, payload, inplace=False, original_path=path)
        print(f"[green]Directory '{path}' encrypted successfully -> '{out_path}'[/green]")
    else:
        print(f"[red]Path '{path}' is neither file nor directory[/red]")

def decrypt_file_or_dir(path: Path, password: str, inplace: bool):
    if not path.is_file():
        print(f"[red]Path '{path}' is not a file[/red]")
        return

    with open(path, 'rb') as f:
        data = f.read()

    try:
        header_b64, encrypted_data = data.split(b'|', 1)
        header_json = base64.b64decode(header_b64)
        header = json.loads(header_json.decode())
    except (ValueError, json.JSONDecodeError, base64.binascii.Error):
        print(f"[red]Invalid file format or corrupted header: {path}[/red]")
        return

    salt = base64.b64decode(header["s"])
    kdf_mode = "fast" if header.get("k", "f") == "f" else "strong"
    key = derive_key(password, salt, kdf_mode)
    fernet = Fernet(key)

    try:
        decrypted_data = fernet.decrypt(encrypted_data)
    except InvalidToken:
        print(f"[red]Decryption failed: Invalid password or corrupted file: {path}[/red]")
        return

    if path.suffix == ".enc" and path.stem.endswith(".zip"):
        target_dir = path.parent / path.stem[:-4]
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            extract_zip_bytes_to_dir(decrypted_data, target_dir)
        except Exception:
            print(f"[red]ZIP extraction failed: corrupted data: {path}[/red]")
            return
        print(f"[green]Directory decrypted successfully -> '{target_dir}'[/green]")
    else:
        if path.suffix.endswith(".enc"):
            out_path = path.with_suffix("")
        else:
            out_path = path.with_suffix(path.suffix + ".dec")
        write_atomic(out_path, decrypted_data, inplace=inplace, original_path=path)
        print(f"[green]File '{path}' decrypted successfully -> '{out_path}'[/green]")

def encrypt_file(file_path: Path, password: str, compress: bool, inplace: bool, kdf_mode: str):
    with open(file_path, 'rb') as f:
        data = f.read()

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt, kdf_mode)
    fernet = Fernet(key)
    encrypted_data = fernet.encrypt(data)

    header = {"s": base64.b64encode(salt).decode(), "k": kdf_mode[0], "c": int(compress)}
    if kdf_mode == "fast":
        header["i"] = PBKDF2_ITERATIONS

    header_b64 = base64.b64encode(json.dumps(header, separators=(',', ':')).encode())
    payload = header_b64 + b'|' + encrypted_data

    out_path = file_path.with_suffix(".enc")
    write_atomic(out_path, payload, inplace=inplace, original_path=file_path)
    print(f"[green]File '{file_path}' encrypted successfully -> '{out_path}'[/green]")

def main():
    parser = argparse.ArgumentParser(
        description="Encrypt or decrypt files/directories using a password (directory → single .zip.enc)"
    )
    parser.add_argument('action', choices=['encrypt', 'decrypt'], help="Action to perform")
    parser.add_argument('path', help="Path to file or directory")
    parser.add_argument('--compress', action='store_true', help="Compress files/directories to ZIP before encryption")
    parser.add_argument('--inplace', action='store_true', help="Replace original file(s) instead of creating new (files only)")
    parser.add_argument('--kdf', choices=['fast', 'strong'], default='fast', help="KDF mode: fast=PBKDF2, strong=scrypt")
    args = parser.parse_args()

    path = Path(args.path)
    if not path.exists():
        print(f"[red]Error: The path '{args.path}' does not exist.[/red]")
        sys.exit(1)

    password = getpass("Enter password: ")
    if args.action == 'encrypt':
        confirm = getpass("Confirm password: ")
        if password != confirm:
            print("[red]Error: Passwords do not match.[/red]")
            sys.exit(1)

    if args.action == 'encrypt':
        encrypt_file_or_dir(path, password, args.compress, args.inplace, args.kdf)
    else:
        decrypt_file_or_dir(path, password, args.inplace)

if __name__ == "__main__":
    main()
