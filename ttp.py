from fastapi import FastAPI, HTTPException
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime
import base64
import os
import uvicorn

app = FastAPI()

ttp_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ttp_public_key = ttp_private_key.public_key()

registered_entities = {}


def create_cert(subject_name, public_key):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)])
    cert = x509.CertificateBuilder().subject_name(subject).issuer_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TTP_ROOT")])
    ).public_key(public_key).serial_number(x509.random_serial_number()
                                           ).not_valid_before(datetime.datetime.utcnow()
                                                              ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=1)
        ).sign(ttp_private_key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@app.get("/get_key")
def get_key():
    return {"pk": ttp_public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}


@app.post("/register")
async def register(data: dict):
    encrypted_id = base64.b64decode(data['encrypted_id'])
    decrypted_id = ttp_private_key.decrypt(encrypted_id, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)).decode()

    pk_obj = serialization.load_pem_public_key(data['public_key'].encode())
    registered_entities[decrypted_id] = pk_obj

    cert = create_cert(decrypted_id, pk_obj)
    return {"certificate": cert}


@app.post("/authenticate")
async def authenticate(data: dict):
    user_id = data['user_id']
    server_id = data['server_id']

    if user_id not in registered_entities or server_id not in registered_entities:
        raise HTTPException(status_code=401, detail="Entity not registered")

    session_key = os.urandom(32)  # Klucz AES

    def encrypt_ks(pk, ks):
        return base64.b64encode(pk.encrypt(
            ks, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )).decode()

    return {
        "ks_user": encrypt_ks(registered_entities[user_id], session_key),
        "ks_server": encrypt_ks(registered_entities[server_id], session_key)
    }

uvicorn.run(app, host="0.0.0.0", port=8000)