# Locker
Cross-platform CLI tool for encrypting and decrypting files and directories using password-based encryption.

---

## Description
`locker.py` is a cross-platform command-line utility to securely encrypt and decrypt files and directories using password-based encryption.

- **Single files:** Encrypted as `.enc`  
- **Directories:** Compressed into `.zip` and then encrypted as `.zip.enc`  
- **Key derivation options:** fast (PBKDF2) or strong (scrypt)  
- **Safe in-place replacement** for files  
- **Minimal dependencies:** `cryptography` and `rich`  

> ⚠️ **Security disclaimer:** This tool has **not undergone formal security auditing**. Use strong passwords and understand that security relies on the underlying Python environment and libraries.

---

## Features

- Encrypt/decrypt both files and entire directories  
- Optional ZIP compression for directories before encryption  
- Key derivation function: PBKDF2 (`fast`) or scrypt (`strong`)  
- Cross-platform: works on Windows, macOS, and Linux  
- Safe in-place file replacement  

---

## Installation

1. Install Python 3.x  
2. Install dependencies:

```bash
pip install -r requirements.txt