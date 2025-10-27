# -*- coding: utf-8 -*-
"""
Spyder Editor

This is a temporary script file.
"""
import socket
import threading
import json
from Crypto.PublicKey import RSA

HOST = 'localhost'
PORT = 12345
clients = {}  # name: conn
pub_keys = {}  # name: RSA key object

def handle_client(conn, addr):
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            msg = json.loads(data.decode())
            if msg['type'] == 'register':
                name = msg['name']
                pub_key_pem = msg['pub_key']
                pub_key = RSA.import_key(pub_key_pem)
                pub_keys[name] = pub_key
                clients[name] = conn
                print(f"Server: Registered {name}")
                # Respond with success
                conn.sendall(json.dumps({"status": "registered"}).encode())
            elif msg['type'] == 'get_pub_key':
                name = msg['name']
                if name in pub_keys:
                    resp = {"pub_key": pub_keys[name].export_key().decode()}
                else:
                    resp = {"error": "User not registered"}
                conn.sendall(json.dumps(resp).encode())
            elif msg['type'] == 'key_exchange':
                to = msg['to']
                encrypted_key = msg['encrypted_key']
                if to in clients:
                    clients[to].sendall(data)  # Forward
                    print(f"Server: Forwarded key exchange to {to}: {encrypted_key}")
                else:
                    print(f"Server: Key exchange failed - {to} not connected")
            elif msg['type'] == 'message':
                to = msg['to']
                ciphertext = msg['ciphertext']
                if to in clients:
                    clients[to].sendall(data)  # Forward
                    print(f"Server: Forwarded encrypted message to {to}: {ciphertext}")
                else:
                    print(f"Server: Message failed - {to} not connected")
    except Exception as e:
        print(f"Server: Error handling client: {e}")
    finally:
        conn.close()

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen(5)
print("Server: Listening on port 12345")
while True:
    conn, addr = server.accept()
    threading.Thread(target=handle_client, args=(conn, addr)).start()