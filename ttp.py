from cryptography.hazmat.backends import default_backend
from fastapi import FastAPI, HTTPException
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime
import base64
import os
import uvicorn
import logging
import requests
from typing import Dict, Tuple, Optional

logging.basicConfig(level=logging.INFO, format='%(asctime)s - [TTP] - %(levelname)s - %(message)s')
app = FastAPI()

## @var ttp_private_key
#  @brief Prywatny klucz RSA serwera TTP.
ttp_private_key: rsa.RSAPrivateKey = rsa.generate_private_key(public_exponent=65537, key_size=4096)

## @var ttp_public_key
#  @brief Publiczny klucz RSA serwera TTP.
ttp_public_key: rsa.RSAPublicKey = ttp_private_key.public_key()

## @var registered_entities
#  @brief Słownik przechowujący zarejestrowane podmioty i ich klucze publiczne.
registered_entities: Dict[str, rsa.RSAPublicKey] = {}


## @brief Tworzy i podpisuje certyfikat X.509 dla rejestrowanej encji.
#  @param subject_name Unikalna nazwa podmiotu.
#  @param public_key Klucz publiczny przypisany do encji.
#  @return Wygenerowany certyfikat w formacie PEM (string).
def create_cert(subject_name: str, public_key: rsa.RSAPublicKey) -> str:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)])
    cert = x509.CertificateBuilder().subject_name(subject).issuer_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TTP_ROOT")])
    ).public_key(public_key).serial_number(x509.random_serial_number()
                                           ).not_valid_before(datetime.datetime.utcnow()
                                                              ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=1)
        ).sign(ttp_private_key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()

## @brief Weryfikuje podpis kryptograficzny certyfikatu X.509.
#  @param cert_pem Zawartość certyfikatu w formacie PEM.
#  @return Krotka zawierająca status weryfikacji oraz nazwę podmiotu (Common Name).
def verify_certificate_signature(cert_pem: str) -> Tuple[bool, Optional[str]]:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
        ttp_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm
        )
        common_name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        return True, common_name
    except Exception as e:
        logging.error(f"BŁĄD WERYFIKACJI PODPISU: Certyfikat został zmodyfikowany lub sfałszowany! {e}")
        return False, None

## @brief Udostępnia klucz publiczny TTP.
#  @return Słownik z kluczem publicznym w formacie PEM.
@app.get("/get_key")
def get_key() -> Dict[str, str]:
    logging.info("Wysłano klucz publiczny TTP do klienta/serwera.")
    return {"pk": ttp_public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}


## @brief Rejestruje nową encję i wystawia dla niej certyfikat X.509.
#  @param data Dane rejestracyjne (zaszyfrowane ID oraz klucz publiczny).
#  @return Słownik zawierający wystawiony certyfikat.
@app.post("/register")
async def register(data: Dict[str, str]) -> Dict[str, str]:
    encrypted_id = base64.b64decode(data['encrypted_id'])
    decrypted_id = ttp_private_key.decrypt(encrypted_id, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)).decode()

    pk_obj = serialization.load_pem_public_key(data['public_key'].encode())
    registered_entities[decrypted_id] = pk_obj

    cert = create_cert(decrypted_id, pk_obj)
    logging.info(f"Pomyślnie zarejestrowano klienta/serwer i wystawiono certyfikat dla: {decrypted_id[:10]}...")
    return {"certificate": cert}


## @brief Dokonuje uwierzytelniania tożsamości serwera.
#  @param data Słownik z zaszyfrowanymi identyfikatorami użytkownika i serwera.
#  @return Status uwierzytelniania serwera.
@app.post("/authenticate_server")
async def authenticate_server(data: Dict[str, str]) -> Dict[str, str]:
    user_id = ttp_private_key.decrypt(
        base64.b64decode(data['user_id']),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    ).decode()

    server_id = ttp_private_key.decrypt(
        base64.b64decode(data['server_id']),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    ).decode()

    if user_id not in registered_entities or server_id not in registered_entities:
        logging.warning(f"Odmowa autentykacji: Niezarejestrowany klient.")
        raise HTTPException(status_code=401, detail="Entity not registered")

    logging.info(f"Serwer {server_id[:10]}... pomyślnie zweryfikowany przez TTP dla użytkownika {user_id[:10]}...")
    return {"status": "Server auth. OK"}


## @brief Uwierzytelnia użytkownika na podstawie certyfikatu i przekazuje klucz sesyjny.
#  @param data Słownik z certyfikatem użytkownika i zaszyfrowanym ID serwera.
#  @return Status oraz zaszyfrowany klucz sesyjny dla użytkownika.
@app.post("/authenticate_user")
async def authenticate_user(data: Dict[str, str]) -> Dict[str, str]:
    cert_pem = data['certificate']
    server_id_raw = base64.b64decode(data['encrypted_server_id'])
    is_valid, decrypted_user_id = verify_certificate_signature(cert_pem)

    if not is_valid:
        logging.critical("CRITICAL: Wykryto sfałszowany certyfikat użytkownika! Przerywam transakcję (Ochrona MitM).")
        raise HTTPException(status_code=401, detail="CRITICAL: Forged certificate signature detected!")

    decrypted_server_id = ttp_private_key.decrypt(server_id_raw,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)).decode()

    session_key = os.urandom(32)
    logging.info(f"Certyfikat poprawny. Generowanie klucza sesji dla {decrypted_user_id[:10]}...")

    def encrypt_ks(pk, ks):
        return base64.b64encode(pk.encrypt(ks,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),label=None))).decode()

    ks_user_encrypted = encrypt_ks(registered_entities[decrypted_user_id], session_key)
    ks_server_encrypted = encrypt_ks(registered_entities[decrypted_server_id], session_key)

    try:
        requests.post("http://localhost:8001/set_session_key", json={"ks_server": ks_server_encrypted})
        logging.info("Wysłano zaszyfrowany klucz sesji do Serwera.")
    except Exception as e:
        logging.error(f"Nie udało się wysłać klucza do serwera: {e}")
        raise HTTPException(status_code=500, detail="Failed to transmit session key to server")

    logging.info("Wysłano zaszyfrowany klucz sesji do Użytkownika.")
    return {"status": "User Auth. OK", "ks_user": ks_user_encrypted}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)