import os
from fastapi import FastAPI, HTTPException
import requests, base64, hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import uvicorn
import logging
import requests

logging.basicConfig(level=logging.INFO, format='%(asctime)s - [SERVER] - %(levelname)s - %(message)s')
app = FastAPI()
my_id = hashlib.sha256(b"SuperServer").hexdigest()
my_priv_key = rsa.generate_private_key(65537, 4096)
my_pub_key = my_priv_key.public_key()
session_key = None
ttp_pub_key = None
my_certificate = None

@app.on_event("startup")
def login():
    global ttp_pub_key, my_certificate
    logging.info("Inicjalizacja serwera i logowanie w TTP...")
    ttp_pk_pem = requests.get("http://localhost:8000/get_key").json()['pk']
    ttp_pk = serialization.load_pem_public_key(ttp_pk_pem.encode())
    ttp_pub_key = ttp_pk
    enc_id = base64.b64encode(ttp_pk.encrypt(my_id.encode(), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode()

    pk_pem = my_pub_key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    res = requests.post("http://localhost:8000/register", json={"encrypted_id": enc_id, "public_key": pk_pem}).json()
    my_certificate = res['certificate']
    logging.info("Serwer pomyślnie zarejestrowany. Zapisano certyfikat X.509.")

@app.post("/request_service")
def service(data: dict):
    logging.info(f"Otrzymano Service Request od klienta: {data['user_id'][:10]}...")
    global session_key, ttp_pub_key
    enc_user_id = base64.b64encode(ttp_pub_key.encrypt(data['user_id'].encode(),padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode()

    enc_server_id = base64.b64encode(ttp_pub_key.encrypt(my_id.encode(),padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode()

    auth_req = {
        "user_id": enc_user_id,
        "server_id": enc_server_id
    }
    res = requests.post("http://localhost:8000/authenticate_server", json=auth_req)

    if res.status_code == 200:
        logging.info("TTP potwierdziło: Server auth. OK, rozpoczęto sesję. Przekierowanie klienta do TTP...")
        return {"status": "User Auth. redirect"}
    else:
        raise HTTPException(status_code=401, detail="TTP rejected authentication")

@app.post("/set_session_key")
def set_session_key(data: dict):
    global session_key
    enc_ks = base64.b64decode(data['ks_server'])
    session_key = my_priv_key.decrypt(
        enc_ks, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    logging.info(f"Otrzymano i odszyfrowano klucz sesji od TTP. Klucz gotowy.")
    return {"status": "Key stored"}

@app.post("/multiply")
def multiply(data: dict):
    global session_key

    nonce = base64.b64decode(data['nonce'])
    ciphertext = base64.b64decode(data['ciphertext'])
    tag = base64.b64decode(data['tag'])

    decryptor = Cipher(algorithms.AES(session_key), modes.GCM(nonce, tag)).decryptor()
    decrypted_msg = decryptor.update(ciphertext) + decryptor.finalize()
    print(f"Otrzymano od klienta: {decrypted_msg.decode()}")

    response_text = f"Serwer zwraca: {int(decrypted_msg.decode())*2}".encode()
    new_nonce = os.urandom(12)
    encryptor = Cipher(algorithms.AES(session_key), modes.GCM(new_nonce)).encryptor()

    res_ciphertext = encryptor.update(response_text) + encryptor.finalize()

    return {
        "ciphertext": base64.b64encode(res_ciphertext).decode(),
        "nonce": base64.b64encode(new_nonce).decode(),
        "tag": base64.b64encode(encryptor.tag).decode()
    }

uvicorn.run(app, host="0.0.0.0", port=8001)