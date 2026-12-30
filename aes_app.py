"""AES encryption/decryption GUI (AES-GCM mode).
Install once:  pip install pycryptodome
Run:           python aes_app.py
"""
import base64
import tkinter as tk
from tkinter import messagebox, scrolledtext

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def check_key(key_text):
    """Turn the typed key into bytes. AES allows 16, 24 or 32 bytes."""
    key = key_text.encode("utf-8")
    if len(key) not in (16, 24, 32):
        raise ValueError(f"Key must be 16, 24 or 32 characters (yours: {len(key)} bytes).")
    return key


def encrypt(plaintext, key_text):
    cipher = AES.new(check_key(key_text), AES.MODE_GCM)   # random nonce is created
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    # Keep nonce (16 bytes) + tag (16 bytes) + ciphertext together, as readable text
    return base64.b64encode(cipher.nonce + tag + ciphertext).decode("ascii")


def decrypt(token, key_text):
    key = check_key(key_text)
    data = base64.b64decode(token)
    nonce, tag, ciphertext = data[:16], data[16:32], data[32:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    # Fails if the key is wrong or the message was modified
    return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")


# ---------- Graphical interface ----------
def set_box(box, text):
    box.delete("1.0", tk.END)
    box.insert("1.0", text)


def get_box(box):
    return box.get("1.0", "end-1c")   # text without the final newline


def on_generate():
    # 16 random bytes shown as 32 hex characters -> used as a 32-byte (256-bit) key
    key_entry.delete(0, tk.END)
    key_entry.insert(0, get_random_bytes(16).hex())


def on_encrypt():
    if not get_box(plain_box):
        messagebox.showwarning("Missing text", "Type a message first.")
        return
    try:
        set_box(cipher_box, encrypt(get_box(plain_box), key_entry.get()))
        set_box(result_box, "")
    except ValueError as error:
        messagebox.showerror("Error", str(error))


def on_decrypt():
    try:
        set_box(result_box, decrypt(get_box(cipher_box).strip(), key_entry.get()))
    except ValueError as error:
        set_box(result_box, "")
        messagebox.showerror("Decryption failed", f"Wrong key or damaged ciphertext.\n{error}")


def add_box(label):
    tk.Label(window, text=label).pack(anchor="w", padx=10)
    box = scrolledtext.ScrolledText(window, height=5, width=70)
    box.pack(padx=10, pady=(0, 8))
    return box


if __name__ == "__main__":
    window = tk.Tk()
    window.title("AES Encryption / Decryption")

    plain_box = add_box("1. Plaintext message")
    tk.Label(window, text="2. Secret key (16, 24 or 32 characters)").pack(anchor="w", padx=10)
    key_entry = tk.Entry(window, width=50)
    key_entry.pack(padx=10)
    tk.Button(window, text="Generate random key", command=on_generate).pack(pady=4)
    tk.Button(window, text="Encrypt", command=on_encrypt).pack(pady=4)
    cipher_box = add_box("3. Ciphertext (Base64)")
    tk.Button(window, text="Decrypt", command=on_decrypt).pack(pady=4)
    result_box = add_box("4. Decrypted message")

    window.mainloop()
