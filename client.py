from socket import *
import hashlib
import time
import pyotp
import random
import json
import string

host = "127.0.0.1"
port = 12345

username = input("Enter username: ")
#password stored as SHA-256, not plain-text
password = "armyground!02"
salt = "s2t3r6o7n8g5m1i8n5d3"
hashed_password = hashlib.sha256((password + salt).encode()).hexdigest()

#totp secret shared between server and user
totp_secret = "HCSTN5DYCSH4FYWU"
totp = pyotp.TOTP(totp_secret)

#generate random nonce 
#ensure unique nonce for each authentication
def nonce(length=16):
    return ''.join(random.choices(string.ascii_letters + string.digits, k=16))

def run_client():
    clientSocket = socket(AF_INET, SOCK_STREAM)
    clientSocket.connect((host, port))
    try:     
        #send request for login
        login_request = {"type": "MFA_AUTH", "username": username}
        clientSocket.send(json.dumps(login_request).encode())
        #receive server response
        try:
            data = clientSocket.recv(4096).decode()
            response = json.loads(data)
        except(json.JSONDecodeError, UnicodeDecodeError):
            return None
        
        if response.get("status") == "failure":
            print("Authentication failure!", response["reason"])
            return
            
        timestamp = response["timestamp"]
        nonce = response["nonce"]
        response_hash = hashlib.sha256((hashed_password + nonce + str(timestamp)).encode()).hexdigest()
        clientSocket.send(json.dumps({ 
                             "nonce": nonce, 
                             "timestamp": timestamp, 
                             "response_hash": response_hash, 
                             "totp": totp.now()
                             }).encode()) 
        try:
            data = clientSocket.recv(4096).decode()
            result = json.loads(data)
        except(json.JSONDecodeError, UnicodeDecodeError):
            print("Invalid response")
            return
        print("Server response:", result)
    except Exception as e:
            print("Client error:", e)
    finally:
            clientSocket.close()

if __name__ == "__main__":
    run_client()