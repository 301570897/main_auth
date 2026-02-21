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
users = {
    "test01": hashed_password
}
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

def gen_session_token(length=32):
    return hashlib.sha256(''.join(random.choices(string.ascii_letters + string.digits, k = 32)).encode()).hexdigest()

def run_server():
    serverSocket = socket(AF_INET, SOCK_STREAM)
    serverSocket.bind((host, port))
    serverSocket.listen()
    print("\nServer listening")
    
    while True:
        conn, addr = serverSocket.accept()
        print("Connected", addr)
        try:
            #login request
            data = conn.recv(4096).decode()
            if not data:
                conn.close()
                continue
            login_request = json.loads(data)
            username = login_request.get("username")
            if username not in users:
                conn.send(json.dumps({
                    "type": "MFA_AUTH", 
                    "status": "failure", 
                    "reason": "Invalid username"}).encode())
                conn.close()
                continue
            #generate challenge
            challenge_nonce = nonce()
            timestamp = time.time()
            challenge = {
                "nonce": challenge_nonce,
                "timestamp": timestamp
                }
            #send challenge to client
            conn.send(json.dumps(challenge).encode())
            #receive authentication response
            data = conn.recv(4096).decode()     
            if not data:
                conn.close()
                continue
            response = json.loads(data)
            #validate nonce
            if response.get("nonce")!= challenge_nonce:
                conn.send(json.dumps({
                    "type": "MFA_AUTH",
                    "status": "failure", 
                    "reason": "Invalid nonce"}).encode())
                conn.close()
                continue
            #validate timestamp 
            #check within time-window 30s
            #reject delayed responses or replayed authentication attempts
            if abs(time.time() - response.get("timestamp", 0)) > 30:
                conn.send(json.dumps({
                    "type": "MFA_AUTH",
                    "status": "failure", 
                    "reason": "Expired timestamp"}).encode())
                conn.close()
                continue
            #prevent replay
            #reject reused nonces 
            #revent replay of captured credentials
            if response["nonce"] in used_nonces:
                conn.send(json.dumps({
                    "type": "MFA_AUTH",
                    "status": "failure", 
                    "reason": "Replay detected"}).encode())
                continue
            used_nonces.add(response["nonce"])
            #recompute hash
            hash = hashlib.sha256((users[username] + response["nonce"] + str(response["timestamp"])).encode()).hexdigest()
            if hash != response.get("response_hash"):
                conn.send(json.dumps({
                    "type": "MFA_AUTH",
                    "status": "failure", 
                    "reason": "Invalid Credentials"}).encode())
                conn.close()
                continue
            #verify totp
            #prevent acces with stolen credentials
            if not totp.verify(response.get("totp")):
                conn.send(json.dumps({
                    "type": "MFA_AUTH",
                    "status": "failure", 
                    "reason": "Invalid TOTP Code"}).encode())
                continue
            #Authentication successful
            #generate session token
            session_token = gen_session_token()
            conn.send(json.dumps({
                "type": "MFA_AUTH", 
                "status": "success",  
                "session_token": session_token}).encode())
            print("\nAuthentication successful")
            conn.close()
        except Exception as e:
            print("Server Error:", e)
        finally:
            conn.close()
    
if __name__ == "__main__":
    run_server() 
