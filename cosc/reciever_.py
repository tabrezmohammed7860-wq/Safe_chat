# -*- coding: utf-8 -*-
"""
Created on Sun Oct 26 21:23:31 2025

@author: tabre
"""

import socket
import json
import os
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP

# Generate RSA key pair
key = RSA.generate(2048)
pub_key = key.publickey()
pub_key_pem = pub_key.export_key().decode()
priv_key = key

# Connect to server
sock = socket.socket()
sock.connect(('localhost', 12345))

# Register
msg = {"type": "register", "name": "Bob", "pub_key": pub_key_pem}
sock.sendall(json.dumps(msg).encode())
# Wait for registration confirmation
data = sock.recv(4096)
resp = json.loads(data.decode())
if resp.get("status") != "registered":
    print("Bob: Registration failed")
    sock.close()
    exit()

print("Bob: Registered successfully")

# Wait for key exchange
session_key = None
try:
    data = sock.recv(4096)
    msg = json.loads(data.decode())
    if msg['type'] == 'key_exchange':
        encrypted_key = bytes.fromhex(msg['encrypted_key'])
        cipher_rsa = PKCS1_OAEP.new(priv_key)
        session_key = cipher_rsa.decrypt(encrypted_key)
        print("Bob (Receiver): Received and decrypted session key")
except Exception as e:
    print(f"Bob: Error in key exchange: {e}")
    sock.close()
    exit()

# Load existing messages if file exists
messages = []
if os.path.exists('messages.json'):
    with open('messages.json', 'r') as f:
        messages = json.load(f)

# Receive messages (for demo, expect one)
while True:
    try:
        data = sock.recv(4096)
        msg = json.loads(data.decode())
        if msg['type'] == 'message':
            ciphertext_hex = msg['ciphertext']
            full_cipher = bytes.fromhex(ciphertext_hex)
            nonce = full_cipher[:16]
            ciphertext = full_cipher[16:-16]
            tag = full_cipher[-16:]
            cipher_aes = AES.new(session_key, AES.MODE_EAX, nonce=nonce)
            plaintext = cipher_aes.decrypt_and_verify(ciphertext, tag).decode()
            print(f"Bob (Receiver): Received encrypted: {ciphertext_hex}")
            print(f"Bob (Receiver): Decrypted plaintext: {plaintext}")
            # Log to messages.json
            messages.append({"ciphertext": ciphertext_hex, "plaintext": plaintext})
            with open('messages.json', 'w') as f:
                json.dump(messages, f, indent=4)
            break  # For demo, receive one and exit
    except Exception as e:
        print(f"Bob: Error receiving message: {e}")
        break

sock.close()