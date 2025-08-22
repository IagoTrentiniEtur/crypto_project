from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import base64


# ------------------------------
# Funções de Criptografia Simétrica (AES)
# ------------------------------
def encrypt_symmetric(text, key):
    """Codifica um texto usando chave simétrica (AES)."""
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(text.encode('utf-8'))
    return base64.b64encode(cipher.nonce + tag + ciphertext).decode('utf-8')


def decrypt_symmetric(ciphertext_b64, key):
    """Descodifica um texto usando chave simétrica (AES)."""
    data = base64.b64decode(ciphertext_b64)
    nonce, tag, ciphertext = data[:16], data[16:32], data[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    text = cipher.decrypt_and_verify(ciphertext, tag)
    return text.decode('utf-8')


# ------------------------------
# Funções de Criptografia Assimétrica (RSA)
# ------------------------------
def generate_rsa_keys():
    """Gera par de chaves RSA (privada e pública)."""
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key


def encrypt_asymmetric(text, public_key_bytes):
    """Codifica um texto usando chave pública RSA."""
    public_key = RSA.import_key(public_key_bytes)
    cipher_rsa = PKCS1_OAEP.new(public_key)
    ciphertext = cipher_rsa.encrypt(text.encode('utf-8'))
    return base64.b64encode(ciphertext).decode('utf-8')


def decrypt_asymmetric(ciphertext_b64, private_key_bytes):
    """Descodifica um texto usando chave privada RSA."""
    private_key = RSA.import_key(private_key_bytes)
    cipher_rsa = PKCS1_OAEP.new(private_key)
    ciphertext = base64.b64decode(ciphertext_b64)
    text = cipher_rsa.decrypt(ciphertext)
    return text.decode('utf-8')


# ------------------------------
# Exemplo de uso
# ------------------------------
if __name__ == "__main__":
    print("===== EXEMPLO SIMÉTRICO (AES) =====")
    aes_key = get_random_bytes(16)  # chave AES 128 bits
    mensagem = "Atividade complementar com criptografia!"
    cifrado = encrypt_symmetric(mensagem, aes_key)
    print("Texto cifrado:", cifrado)
    decifrado = decrypt_symmetric(cifrado, aes_key)
    print("Texto decifrado:", decifrado)

    print("\n===== EXEMPLO ASSIMÉTRICO (RSA) =====")
    priv, pub = generate_rsa_keys()
    cifrado_rsa = encrypt_asymmetric(mensagem, pub)
    print("Texto cifrado:", cifrado_rsa)
    decifrado_rsa = decrypt_asymmetric(cifrado_rsa, priv)
    print("Texto decifrado:", decifrado_rsa)
