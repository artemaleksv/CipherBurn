import os
import uuid
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = FastAPI(title="CipherBurn API", version="1.0.0")

SERVER_KEY = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(SERVER_KEY)

vault = {}

class SecretCreate(BaseModel):
    payload: str

@app.post("/secret")
def create_secret(secret: SecretCreate):
    secret_id = str(uuid.uuid4())
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, secret.payload.encode('utf-8'), None)
    vault[secret_id] = nonce + ciphertext
    return {"id": secret_id, "status": "stored"}

@app.get("/secret/{secret_id}")
def get_secret(secret_id: str):
    if secret_id not in vault:
        raise HTTPException(status_code=404, detail="Not found or already burned.")
    
    encrypted_data = vault.pop(secret_id)
    nonce, ciphertext = encrypted_data[:12], encrypted_data[12:]
    
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return {"payload": plaintext.decode('utf-8'), "status": "Burned from memory."}
    except Exception:
        raise HTTPException(status_code=500, detail="Decryption failed.")
