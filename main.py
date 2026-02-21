import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ==============================
# KEY GENERATION (PBKDF2)
# ==============================

def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit key
        salt=salt,
        iterations=300000,  # strong iteration count
        backend=default_backend()
    )
    return kdf.derive(password.encode())

# ==============================
# PASSWORD STRENGTH CHECK
# ==============================

def check_password_strength(password):
    if len(password) < 8:
        return "Weak"
    if not re.search("[A-Z]", password):
        return "Medium"
    if not re.search("[0-9]", password):
        return "Medium"
    if not re.search("[@#$%^&+=]", password):
        return "Medium"
    return "Strong"

# ==============================
# ENCRYPT FUNCTION (AES-256-GCM)
# ==============================

def encrypt_file():
    file_path = filedialog.askopenfilename()
    if not file_path:
        return
    
    password = password_entry.get()
    if not password:
        messagebox.showerror("Error", "Please enter a password")
        return

    strength = check_password_strength(password)
    messagebox.showinfo("Password Strength", f"Password Strength: {strength}")

    try:
        salt = os.urandom(16)
        key = generate_key(password, salt)

        aesgcm = AESGCM(key)
        nonce = os.urandom(12)

        with open(file_path, 'rb') as f:
            data = f.read()

        encrypted_data = aesgcm.encrypt(nonce, data, None)

        output_file = file_path + ".secure"
        with open(output_file, 'wb') as f:
            f.write(salt + nonce + encrypted_data)

        messagebox.showinfo("Success", "File Encrypted Successfully!")

    except Exception as e:
        messagebox.showerror("Error", str(e))

# ==============================
# DECRYPT FUNCTION
# ==============================

def decrypt_file():
    file_path = filedialog.askopenfilename()
    if not file_path:
        return

    password = password_entry.get()
    if not password:
        messagebox.showerror("Error", "Please enter a password")
        return

    try:
        with open(file_path, 'rb') as f:
            file_data = f.read()

        salt = file_data[:16]
        nonce = file_data[16:28]
        encrypted_data = file_data[28:]

        key = generate_key(password, salt)
        aesgcm = AESGCM(key)

        decrypted_data = aesgcm.decrypt(nonce, encrypted_data, None)

        output_file = file_path.replace(".secure", "_decrypted")
        with open(output_file, 'wb') as f:
            f.write(decrypted_data)

        messagebox.showinfo("Success", "File Decrypted Successfully!")

    except Exception:
        messagebox.showerror("Error", "Incorrect password or file corrupted!")

# ==============================
# GUI
# ==============================

root = tk.Tk()
root.title("Advanced AES-256-GCM Encryption Tool")
root.geometry("400x250")
root.resizable(False, False)

tk.Label(root, text="Secure File Encryption Tool", font=("Arial", 14, "bold")).pack(pady=10)

tk.Label(root, text="Enter Password:", font=("Arial", 11)).pack(pady=5)

password_entry = tk.Entry(root, show="*", width=30)
password_entry.pack(pady=5)

tk.Button(root, text="Encrypt File", command=encrypt_file, width=20, bg="green", fg="white").pack(pady=10)

tk.Button(root, text="Decrypt File", command=decrypt_file, width=20, bg="blue", fg="white").pack(pady=5)

root.mainloop()