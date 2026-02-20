from socket import *
import hashlib
import time
import pyotp
import random
import json
import string

host = "127.0.0.1"
port = 12345

#password stored as SHA-256, not plain-text
password = "armyground!02"
salt = "s2t3r6o7n8g5m1i8n5d3"
hashed_password = hashlib.sha256((password + salt).encode()).hexdigest()

#totp secret shared between server and user
totp_secret = "HCSTN5DYCSH4FYWU"
totp = pyotp.TOTP(totp_secret)

#prevent replay attacks where attacker resent captured authentication messages
#store used nonces to prevent replay attacks
used_nonces = set()

#generate random nonce 
#ensure unique nonce for each authentication
def nonce(length=16):
    return ''.join(random.choices(string.ascii_letters + string.digits, k=16))

def run_server():
    serverSocket = socket(AF_INET, SOCK_STREAM)
    serverSocket.bind((host, port))
    serverSocket.listen()
    print("\nServer listening")
    
    conn, addr = serverSocket.accept()
    print("Connected", addr)
    
    #login request
    conn.recv(4096).decode()
    
    #generate challenge
    challenge_nonce = nonce()
    timestamp = time.time()
    
    challenge = {
        "nonce": challenge_nonce,
        "timestamp": timestamp
    }
    
    #send challenge to client
    conn.send(json.dumps(challenge).encode())
    
    #authentication response
    response = json.loads(conn.recv(4096).decode())
    print("\nAuthentication response received:", response)
    
    if response["nonce"] != challenge_nonce:
        conn.send(json.dumps({"status": "failure", "reason": "Invalid nonce"}).encode())
        return
    
    #prevent replay
    #reject reused nonces 
    # prevent replay of captured credentials
    if response["nonce"] in used_nonces:
        conn.send(json.dumps({"status": "failure", "reason": "Replay detected"}).encode())
        return
    
    used_nonces.add(response["nonce"])
    
    #validate timestamp 
    #check within time-window 30s
    # reject delayed responses or replayed authentication attempts
    if abs(time.time() - response["timestamp"]) > 30:
        conn.send(json.dumps({"status": "failure", "reason": "Expired timestamp"}).encode())
        return
    
    #recompute hash
    hash = hashlib.sha256((hashed_password + response["nonce"] + str(response["timestamp"])).encode()).hexdigest()
    if hash != response["response_hash"]:
        conn.send(json.dumps({"status": "failure", "reason": "Invalid Credentials"}).encode())
        return
    
    #verify totp
    #prevent acces with stolen credentials
    if not totp.verify(response["totp"]):
        conn.send(json.dumps({"status": "failure", "reason": "Invalid TOTP Code"}).encode())
        return
    
    #Authentication successful
    conn.send(json.dumps({"status": "success"}).encode())
    print("\nAuthentication successful")
    
    conn.close()
    
def run_client():
    clientSocket = socket(AF_INET, SOCK_STREAM)
    clientSocket.connect((host, port))
        
    #send request for login
    login_request = {"type": "login_request", "username": "test01", "timestamp": time.time()}
    clientSocket.send(json.dumps(login_request).encode())
    challenge = json.loads(clientSocket.recv(4096).decode())                            #receive server challenge
        
    password_hash = hashlib.sha256((password + salt).encode()).hexdigest()
    response_hash = hashlib.sha256((password_hash + challenge["nonce"] + str(challenge["timestamp"])).encode()).hexdigest()
        
    auth_response = { "nonce": challenge["nonce"], "timestamp": challenge["timestamp"], "response_hash": response_hash, "totp": totp.now()}
    clientSocket.send(json.dumps(auth_response).encode())
        
    result = json.loads(clientSocket.recv(4096).decode())
    print("\nServer Response:", result)
        
    clientSocket.close()
    