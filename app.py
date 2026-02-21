import streamlit as st
import os
import hashlib
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

# =====================================
# PAGE CONFIG
# =====================================

st.set_page_config(page_title="Hybrid Encryption Platform", page_icon="🔐")
st.title("🔐 Hybrid AES + RSA Encryption Platform")
st.write("Enterprise-Level Secure File Encryption System")

HEADER = b"HYBRID_NEHA_V1"

# =====================================
# RSA KEY GENERATION
# =====================================

st.subheader("🔑 Generate RSA Key Pair")

if st.button("Generate RSA Keys"):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    st.download_button("Download Private Key", private_bytes, "private_key.pem")
    st.download_button("Download Public Key", public_bytes, "public_key.pem")

# =====================================
# MODE
# =====================================

mode = st.radio("Select Mode:", ["Encrypt", "Decrypt"])

uploaded_files = st.file_uploader("Upload File(s)", accept_multiple_files=True)

# =====================================
# ENCRYPTION
# =====================================

if mode == "Encrypt" and uploaded_files:

    public_key_file = st.file_uploader("Upload Public Key (.pem)", type=["pem"])

    if public_key_file:
        public_key = serialization.load_pem_public_key(
            public_key_file.read(),
            backend=default_backend()
        )

        for uploaded_file in uploaded_files:

            file_data = uploaded_file.read()
            file_hash = hashlib.sha256(file_data).hexdigest()

            # Generate random AES key
            aes_key = AESGCM.generate_key(bit_length=256)
            aesgcm = AESGCM(aes_key)
            nonce = os.urandom(12)

            encrypted_data = aesgcm.encrypt(nonce, file_data, None)

            # Encrypt AES key using RSA
            encrypted_key = public_key.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

            # Structured Format:
            # HEADER | AES_KEY_LEN | ENC_AES_KEY | NONCE | HASH | DATA
            final_data = (
                HEADER +
                struct.pack("I", len(encrypted_key)) +
                encrypted_key +
                nonce +
                file_hash.encode() +
                encrypted_data
            )

            st.success(f"{uploaded_file.name} Encrypted Successfully!")
            st.write(f"🔎 SHA-256: `{file_hash}`")

            st.download_button(
                label=f"Download {uploaded_file.name}.secure",
                data=final_data,
                file_name=uploaded_file.name + ".secure",
                mime="application/octet-stream"
            )

# =====================================
# DECRYPTION
# =====================================

if mode == "Decrypt" and uploaded_files:

    private_key_file = st.file_uploader("Upload Private Key (.pem)", type=["pem"])

    if private_key_file:
        private_key = serialization.load_pem_private_key(
            private_key_file.read(),
            password=None,
            backend=default_backend()
        )

        for uploaded_file in uploaded_files:

            file_data = uploaded_file.read()

            try:
                if file_data[:len(HEADER)] != HEADER:
                    st.error("Invalid file format!")
                    continue

                index = len(HEADER)

                key_len = struct.unpack("I", file_data[index:index+4])[0]
                index += 4

                encrypted_key = file_data[index:index+key_len]
                index += key_len

                nonce = file_data[index:index+12]
                index += 12

                original_hash = file_data[index:index+64].decode()
                index += 64

                encrypted_data = file_data[index:]

                # Decrypt AES key
                aes_key = private_key.decrypt(
                    encrypted_key,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )

                aesgcm = AESGCM(aes_key)
                decrypted_data = aesgcm.decrypt(nonce, encrypted_data, None)

                new_hash = hashlib.sha256(decrypted_data).hexdigest()

                if new_hash != original_hash:
                    st.error("Integrity check failed!")
                    continue

                st.success(f"{uploaded_file.name} Decrypted Successfully!")
                st.write(f"🔎 Verified SHA-256: `{new_hash}`")

                st.download_button(
                    label=f"Download {uploaded_file.name}_decrypted",
                    data=decrypted_data,
                    file_name=uploaded_file.name.replace(".secure", "_decrypted"),
                    mime="application/octet-stream"
                )

            except Exception:
                st.error(f"Decryption failed: {uploaded_file.name}")