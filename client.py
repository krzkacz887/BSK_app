import os

import customtkinter as ctk
import requests
import hashlib
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

class Client(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Client BSK")
        self.geometry("500x600")

        self.my_id = hashlib.sha256(b"TestUser").hexdigest()
        self.priv_key = rsa.generate_private_key(65537, 2048)
        self.pub_key = self.priv_key.public_key()
        self.session_key = None

        # GUI ====================================================

        self.label = ctk.CTkLabel(self, text="GUI klienta")
        self.label.pack(pady=20)

        self.status_box = ctk.CTkTextbox(self, width=400, height=200)
        self.status_box.pack(pady=10)
        self.status_box.insert("0.0", "start.\n")

        self.btn_register = ctk.CTkButton(self, text="1. Zarejestruj w TTP", command=self.register_in_ttp)
        self.btn_register.pack(pady=10)

        self.btn_service = ctk.CTkButton(self, text="2. Poproś o Usługę (Serwer)", command=self.request_service, state="disabled")
        self.btn_service.pack(pady=10)

        self.btn_mult = ctk.CTkButton(self, text="3. Wymień dane (Serwer)", command=self.exchange,state="disabled")
        self.btn_mult.pack(pady=10)

        self.btn_clear = ctk.CTkButton(self, text="Wyczyść", fg_color="gray", command=lambda: self.status_box.delete("0.0", "end"))
        self.btn_clear.pack(pady=20)

    def log(self, message):
        self.status_box.insert("end", f"> {message}\n")
        self.status_box.see("end")

    # Rej ID w TTP =============================================
    def register_in_ttp(self):
        self.log("Pobieranie klucza publicznego TTP...")
        ttp_res = requests.get("http://localhost:8000/get_key").json()
        ttp_pk = serialization.load_pem_public_key(ttp_res['pk'].encode())

        self.log("Szyfrowanie ID i wysyłanie rejestracji...")
        enc_id = base64.b64encode(ttp_pk.encrypt(self.my_id.encode(), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode()

        pub_pem = self.pub_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

        reg_res = requests.post("http://localhost:8000/register", json={"encrypted_id": enc_id, "public_key": pub_pem})

        if reg_res.status_code == 200:
            self.log("Sukces: Zarejestrowano i otrzymano certyfikat.")
            self.btn_service.configure(state="normal")
            self.btn_register.configure(state="disabled")

    # Zapytanie do Server ===========================================================
    def request_service(self):
        self.log("Wysyłanie Service Request do Serwera...")
        raw_res = requests.post("http://localhost:8001/request_service", json={"user_id": self.my_id})
        res = raw_res.json()
        self.log("Otrzymano zaszyfrowany klucz sesji.")
        enc_ks = base64.b64decode(res['ks_user_encrypted'])

        self.session_key = self.priv_key.decrypt(enc_ks,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

        if raw_res.status_code == 200:
            self.log("SESJA OTWARTA. Klucz Ks: {self.session_key.hex()[:16]}...")
            self.btn_service.configure(state="disabled")
            self.btn_mult.configure(state="normal")


    # Komunikacja  klient - serwer ===============
    def exchange(self):
        self.log("Szyfrowanie danych kluczem sesji (AES-GCM)...")
        secret_message = b"6"
        nonce = os.urandom(12)

        cipher = Cipher(algorithms.AES(self.session_key), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(secret_message) + encryptor.finalize()

        payload = {
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "tag": base64.b64encode(encryptor.tag).decode()
        }

        self.log("Nadanie wiadomości...")
        res = requests.post("http://localhost:8001/multiply", json=payload).json()
        s_nonce = base64.b64decode(res['nonce'])
        s_ciphertext = base64.b64decode(res['ciphertext'])
        s_tag = base64.b64decode(res['tag'])
        decryptor = Cipher(algorithms.AES(self.session_key), modes.GCM(s_nonce, s_tag)).decryptor()
        response = decryptor.update(s_ciphertext) + decryptor.finalize()

        self.log(f"Odpowiedź serwera: {secret_message} * 2 = {response.decode()}")

app = Client()
app.mainloop()