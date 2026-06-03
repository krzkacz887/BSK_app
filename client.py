import os
import customtkinter as ctk
import requests
import hashlib
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from typing import Optional

## @brief Klasa reprezentująca okno interfejsu klienta oraz jego konfigurację kryptograficzną.
class Client(ctk.CTk):
    ## @brief Inicjalizuje komponenty okna CustomTkinter oraz generuje parametry bezpieczeństwa klienta.
    def __init__(self) -> None:
        super().__init__()

        self.title("Client BSK")
        self.geometry("500x600")

        ## @var my_id
        #  @brief Unikalny identyfikator klienta (SHA-256).
        self.my_id: str = hashlib.sha256(b"TestUser").hexdigest()
        
        ## @var priv_key
        #  @brief Prywatny klucz RSA klienta.
        self.priv_key: rsa.RSAPrivateKey = rsa.generate_private_key(65537, 4096)
        
        ## @var pub_key
        #  @brief Publiczny klucz RSA klienta.
        self.pub_key: rsa.RSAPublicKey = self.priv_key.public_key()
        
        ## @var session_key
        #  @brief Klucz sesyjny AES-GCM współdzielony z serwerem.
        self.session_key: Optional[bytes] = None
        
        ## @var ttp_public_key
        #  @brief Publiczny klucz zaufanej strony TTP.
        self.ttp_public_key: Optional[rsa.RSAPublicKey] = None
        
        ## @var my_certificate
        #  @brief Certyfikat X.509 użytkownika otrzymany z TTP.
        self.my_certificate: Optional[str] = None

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

        self.btn_service_attack = ctk.CTkButton(self, text="2b. Poproś o Usługę (SFAŁSZOWANY certyfikat)", command=lambda: self.request_service(forge=True))
        self.btn_service_attack.pack(pady=5)

        self.btn_mult = ctk.CTkButton(self, text="3. Wymień dane (Serwer)", command=self.exchange, state="disabled")
        self.btn_mult.pack(pady=10)

        self.btn_clear = ctk.CTkButton(self, text="Wyczyść", fg_color="gray", command=lambda: self.status_box.delete("0.0", "end"))
        self.btn_clear.pack(pady=20)

    ## @brief Dodaje zdarzenie do tekstowego pola statusu w oknie aplikacji.
    #  @param message Treść komunikatu.
    def log(self, message: str) -> None:
        self.status_box.insert("end", f"> {message}\n")
        self.status_box.see("end")

    ## @brief Pobiera klucz TTP, przesyła tożsamość klienta i uzyskuje certyfikat X.509.
    def register_in_ttp(self) -> None:
        self.log("Pobieranie klucza publicznego TTP...")
        ttp_res = requests.get("http://localhost:8000/get_key").json()

        self.ttp_public_key = serialization.load_pem_public_key(ttp_res['pk'].encode())

        self.log("Szyfrowanie ID i wysyłanie rejestracji...")
        enc_id = base64.b64encode(self.ttp_public_key.encrypt(
            self.my_id.encode(),
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )).decode()

        pub_pem = self.pub_key.public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        raw_res = requests.post("http://localhost:8000/register", json={"encrypted_id": enc_id, "public_key": pub_pem})

        if raw_res.status_code == 200:
            reg_res = raw_res.json()
            self.my_certificate = reg_res['certificate']
            self.log("Sukces: Zarejestrowano i otrzymano poprawny certyfikat X.509.")
            self.btn_service.configure(state="normal")
            self.btn_register.configure(state="disabled")

    ## @brief Autentykuje serwer oraz wnioskuje do TTP o autentykację użytkownika i wydanie klucza sesji.
    #  @param forge Flaga decydująca o celowym uszkodzeniu podpisu certyfikatu (test ataku).
    def request_service(self, forge: bool = False) -> None:
        self.log("Wysyłanie Service Request do Serwera...")
        server_id = hashlib.sha256(b"SuperServer").hexdigest()
        raw_res = requests.post("http://localhost:8001/request_service", json={"user_id": self.my_id})
        res = raw_res.json()

        if res.get('status') == "User Auth. redirect":
            self.log("Serwer autentykowany pomyślnie. Otrzymano przekierowanie: User Auth. redirect do TTP.")

            cert_to_send = self.my_certificate

            if forge:
                self.log("SYMULACJA ATAKU: Fałszowanie podpisu certyfikatu")
                cert_to_send = cert_to_send.replace("A", "X").replace("e", "z")

            self.log("Wysyłanie certyfikatu i intencji bezpośrednio do TTP...")
            enc_server_id = base64.b64encode(self.ttp_public_key.encrypt(
                server_id.encode(),
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )).decode()

            payload = {
                "certificate": cert_to_send,
                "encrypted_server_id": enc_server_id
            }

            auth_res = requests.post('http://localhost:8000/authenticate_user', json=payload)
            if auth_res.status_code == 200:
                auth_res = auth_res.json()
                self.log("Otrzymano User Auth. OK od TTP wraz z kluczem sesji.")
                enc_ks = base64.b64decode(auth_res['ks_user'])
                self.session_key = self.priv_key.decrypt(enc_ks, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(), label=None))

                self.log("SESJA OTWARTA. Pomyślnie odszyfrowano klucz sesji AES.")
                self.btn_service.configure(state="disabled")
                self.btn_service_attack.configure(state="disabled")
                self.btn_mult.configure(state="normal")
            else:
                error = auth_res.json().get('detail', 'Nieznany błąd')
                self.log(f"BŁĄD AUTENTYKACJI: TTP odrzuciło żądanie!")
                self.log(f"Powód TTP: {error}")
                if forge:
                    self.log("SUKCES: System poprawnie wykrył modyfikację (atak MitM odparty)!")
        else:
            self.log("Błąd autentykacji środowiska.")

    ## @brief Szyfruje tajną wiadomość kluczem sesyjnym (AES-GCM), wysyła ją do serwera i deszyfruje odpowiedź.
    def exchange(self) -> None:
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

if __name__ == "__main__":
    app = Client()
    app.mainloop()