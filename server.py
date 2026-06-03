import os
from fastapi import FastAPI, HTTPException
import requests, base64, hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import uvicorn
import logging
from typing import Dict, Optional

logging.basicConfig(level=logging.INFO, format='%(asctime)s - [SERVER] - %(levelname)s - %(message)s')
app = FastAPI()

## @var my_id
#  @brief Identyfikator serwera w postaci skrótu SHA-256.
my_id: str = hashlib.sha256(b"SuperServer").hexdigest()

## @var my_priv_key
#  @brief Prywatny klucz RSA serwera.
my_priv_key: rsa.RSAPrivateKey = rsa.generate_private_key(65537, 4096)

## @var my_pub_key
#  @brief Publiczny klucz RSA serwera.
my_pub_key: rsa.RSAPublicKey = my_priv_key.public_key()

## @var session_key
#  @brief Wspólny klucz sesyjny AES przekazany z TTP.
session_key: Optional[bytes] = None

## @var ttp_pub_key
#  @brief Publiczny klucz urzędu TTP.
ttp_pub_key: Optional[rsa.RSAPublicKey] = None

## @var my_certificate
#  @brief Certyfikat X.509 serwera w formacie PEM.
my_certificate: Optional[str] = None

## @brief Logowanie serwera w bazie danych TTP podczas startu aplikacji.
@app.on_event("startup")
def login() -> None:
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

## @brief Przyjmuje zgłoszenie chęci komunikacji od klienta i inicjuje proces weryfikacji w TTP.
#  @param data Słownik zawierający identyfikator użytkownika.
#  @return Instrukcja przekierowania autentykacji do TTP.
@app.post("/request_service")
def service(data: Dict[str, str]) -> Dict[str, str]:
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

## @brief Odbiera i deszyfruje klucz sesyjny wysłany z urzędu TTP.
#  @param data Słownik zawierający zaszyfrowany klucz sesyjny.
#  @return Status potwierdzający zapisanie klucza.
@app.post("/set_session_key")
def set_session_key(data: Dict[str, str]) -> Dict[str, str]:
    global session_key
    enc_ks = base64.b64decode(data['ks_server'])
    session_key = my_priv_key.decrypt(
        enc_ks, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    logging.info(f"Otrzymano i odszyfrowano klucz sesji od TTP. Klucz gotowy.")
    return {"status": "Key stored"}

## @brief Realizuje bezpieczną usługę mnożenia danych z wykorzystaniem szyfrowania AES-GCM.
#  @param data Paczka danych (ciphertext, nonce, tag).
#  @return Słownik z zaszyfrowanym wynikiem operacji matematycznej.
@app.post("/multiply")
def multiply(data: Dict[str, str]) -> Dict[str, str]:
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

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8001)