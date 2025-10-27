# -*- coding: utf-8 -*-
"""
Created on Sun Oct 26 21:22:36 2025

@author: tabre
"""

import socket
import json
import os
import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes

# Generate RSA key pair
key = RSA.generate(2048)
pub_key = key.publickey()
pub_key_pem = pub_key.export_key().decode()
priv_key = key  # Not used here, but kept for completeness

# Connect to server
sock = socket.socket()
sock.connect(('localhost', 12345))

# Register
msg = {"type": "register", "name": "Alice", "pub_key": pub_key_pem}
sock.sendall(json.dumps(msg).encode())
# Wait for registration confirmation
data = sock.recv(4096)
resp = json.loads(data.decode())
if resp.get("status") != "registered":
    print("Alice: Registration failed")
    sock.close()
    exit()

print("Alice: Registered successfully")

# Get Bob's public key (retry if not available)
bob_pub = None
for _ in range(10):  # Retry up to 10 times
    sock.sendall(json.dumps({"type": "get_pub_key", "name": "Bob"}).encode())
    data = sock.recv(4096)
    resp = json.loads(data.decode())
    if "pub_key" in resp:
        bob_pub_pem = resp['pub_key']
        bob_pub = RSA.import_key(bob_pub_pem)
        print("Alice: Got Bob's public key")
        break
    else:
        print("Alice: Bob not registered yet, retrying...")
        time.sleep(1)
if not bob_pub:
    print("Alice: Could not get Bob's key, exiting")
    sock.close()
    exit()

# Generate and exchange session key
session_key = get_random_bytes(32)  # AES-256
cipher_rsa = PKCS1_OAEP.new(bob_pub)
encrypted_key = cipher_rsa.encrypt(session_key)
msg = {"type": "key_exchange", "to": "Bob", "encrypted_key": encrypted_key.hex()}
sock.sendall(json.dumps(msg).encode())
print("Alice: Sent session key to Bob")

# Load existing messages if file exists
messages = []
if os.path.exists('messages.json'):
    with open('messages.json', 'r') as f:
        messages = json.load(f)

# Send messages (CLI loop - for demo, send one and quit)
while True:
    plaintext = input("Alice (Sender): Enter message (or press Enter to quit): ")
    if not plaintext:
        break
    # Encrypt with AES
    cipher_aes = AES.new(session_key, AES.MODE_EAX)
    ciphertext, tag = cipher_aes.encrypt_and_digest(plaintext.encode())
    nonce = cipher_aes.nonce
    full_cipher = nonce + ciphertext + tag
    ciphertext_hex = full_cipher.hex()
    # Log to messages.json
    messages.append({"ciphertext": ciphertext_hex, "plaintext": plaintext})
    with open('messages.json', 'w') as f:
        json.dump(messages, f, indent=4)
    print(f"Alice: Logged message - Ciphertext: {ciphertext_hex}, Plaintext: {plaintext}")
    # Send to server
    msg = {"type": "message", "to": "Bob", "ciphertext": ciphertext_hex}
    sock.sendall(json.dumps(msg).encode())
    print("Alice: Message sent to server")
    break  # For demo, send one message and exit

sock.close()