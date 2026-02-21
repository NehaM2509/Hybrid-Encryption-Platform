# 🔐 Advanced Secure File Encryption Web App

A web-based file encryption and decryption system built using AES-256-GCM.

## Features
- AES-256-GCM authenticated encryption
- PBKDF2 key derivation (300,000 iterations)
- Password strength validation
- Tamper detection
- Secure file upload & download

## Tech Stack
- Python
- Streamlit
- Cryptography library

## Run Locally
pip install -r requirements.txt
python -m streamlit run app.py