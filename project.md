## WQD7010 NETWORK AND SECURITY 
OCCURRENCE 2
SEMESTER 2 SESSION 2025/2026
_INDIVIDUAL PROJECT_

STUDENT’S NAME : BARKAVI A/P P CHEVEN (23093149)

LECTURER’S NAME : DR. SAAIDAL RAZALLI BIN AZZUHRI [ saaidal@um.edu.my ]

SUBMISSION DATE : 14/05/2026


```python
pip install cryptography
```

    Requirement already satisfied: cryptography in ./Library/jupyterlab-desktop/jlab_server/lib/python3.12/site-packages (48.0.0)
    Requirement already satisfied: cffi>=2.0.0 in ./Library/jupyterlab-desktop/jlab_server/lib/python3.12/site-packages (from cryptography) (2.0.0)
    Requirement already satisfied: pycparser in ./Library/jupyterlab-desktop/jlab_server/lib/python3.12/site-packages (from cffi>=2.0.0->cryptography) (2.22)
    Note: you may need to restart the kernel to use updated packages.



```python
from hashlib import sha256, sha512
import hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
```

### PART 1: RSA BLOCK ENCRYPTION


```python
p = 3557
q = 2579
e = 65537

N = p * q
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)

blocks = {
    "he": 104 * 256 + 101,
    "ll": 108 * 256 + 108,
    "o": 111
}

print("N =", N)
print("phi(N) =", phi)
print("d =", d)
print("Public key =", (N, e))
print("Private key =", (N, d))

for text, M in blocks.items():
    C = pow(M, e, N)
    M_dec = pow(C, d, N)
    print(f"Block '{text}' -> M = {M}, C = {C}, decrypted = {M_dec}")

whole = (((((ord('h') * 256) + ord('e')) * 256 + ord('l')) * 256 + ord('l')) * 256 + ord('o'))
print("Whole 'hello' as one integer =", whole)
print("Whole 'hello' mod N =", whole % N)
```

    N = 9173503
    phi(N) = 9167368
    d = 4922825
    Public key = (9173503, 65537)
    Private key = (9173503, 4922825)
    Block 'he' -> M = 26725, C = 8499845, decrypted = 26725
    Block 'll' -> M = 27756, C = 4810933, decrypted = 27756
    Block 'o' -> M = 111, C = 4861647, decrypted = 111
    Whole 'hello' as one integer = 448378203247
    Whole 'hello' mod N = 4897116


### PART 2: DIFFIE-HELLMAN KEY EXCHANGE WITH SYMMETRIC ENCRYPTION


```python
p_dh = 7919
g = 10
xA = 1234
xB = 5678

YA = pow(g, xA, p_dh)
YB = pow(g, xB, p_dh)
KAB = pow(YB, xA, p_dh)
KBA = pow(YA, xB, p_dh)

print("YA =", YA)
print("YB =", YB)
print("KAB =", KAB)
print("KBA =", KBA)

key = sha256(str(KAB).encode()).digest()[:16]
print("Derived AES-128 key (hex) =", key.hex())
plaintext = b"TRANSFER RM5000 TO ACCOUNT B"
nonce = bytes.fromhex("00112233445566778899aabb")

aesgcm = AESGCM(key)
ct_tag = aesgcm.encrypt(nonce, plaintext, None)
ciphertext = ct_tag[:-16]
tag = ct_tag[-16:]
print("Nonce =", nonce.hex())
print("Ciphertext =", ciphertext.hex())
print("Tag =", tag.hex())

decrypted = aesgcm.decrypt(nonce, ct_tag, None)
print("Decrypted plaintext =", decrypted.decode())
```

    YA = 4993
    YB = 6521
    KAB = 6682
    KBA = 6682
    Derived AES-128 key (hex) = 2a437e50df2424d78e03ace334e1a281
    Nonce = 00112233445566778899aabb
    Ciphertext = 2f6ca67690f03662df9a36aaaf0fc718987eec48f3c097f8ddd2ae19
    Tag = c23cdf3120997a9bddf1011f1aec86d9
    Decrypted plaintext = TRANSFER RM5000 TO ACCOUNT B



```python
# MITM
print("\nMITM attack ")
xE1 = 1111
xE2 = 2222
YE1 = pow(g, xE1, p_dh)
YE2 = pow(g, xE2, p_dh)

K_AE = pow(YE1, xA, p_dh)
K_EA = pow(YA, xE1, p_dh)
K_EB = pow(YB, xE2, p_dh)
K_BE = pow(YE2, xB, p_dh)
print("YE1 =", YE1)
print("YE2 =", YE2)
print("K_AE =", K_AE, "K_EA =", K_EA)
print("K_EB =", K_EB, "K_BE =", K_BE)

key_AE = sha256(str(K_AE).encode()).digest()[:16]
key_EB = sha256(str(K_EB).encode()).digest()[:16]

nonce1 = bytes.fromhex("0f1e2d3c4b5a69788796a5b4")
ct1_tag = AESGCM(key_AE).encrypt(nonce1, plaintext, None)
eve_plain = AESGCM(key_AE).decrypt(nonce1, ct1_tag, None)
print("Eve decrypted =", eve_plain.decode())

modified = eve_plain.replace(b"RM5000", b"RM9000")
nonce2 = bytes.fromhex("abcdef1234567890fedcba98")
ct2_tag = AESGCM(key_EB).encrypt(nonce2, modified, None)
bob_plain = AESGCM(key_EB).decrypt(nonce2, ct2_tag, None)
print("Modified by Eve =", modified.decode())
print("Bob decrypted =", bob_plain.decode())
```

    
    MITM attack 
    YE1 = 4232
    YE2 = 4965
    K_AE = 16 K_EA = 16
    K_EB = 364 K_BE = 364
    Eve decrypted = TRANSFER RM5000 TO ACCOUNT B
    Modified by Eve = TRANSFER RM9000 TO ACCOUNT B
    Bob decrypted = TRANSFER RM9000 TO ACCOUNT B


### PART 3: HASH FUNCTION AND AVALANCHE EFFECT ANALYSIS


```python
M1 = b"TRANSFER RM5000 TO ACCOUNT B"
M2 = b"TRANSFER RM9000 TO ACCOUNT B"

H1 = sha512(M1).hexdigest()
H2 = sha512(M2).hexdigest()

print("SHA-512(M1) =", H1)
print("SHA-512(M2) =", H2)
```

    SHA-512(M1) = fd83b36a65e87f92a0ad0f65a74cf57c5c55586cfa963641b79904ae3ed56d976007654c4fa555c9cc91f3fdc7539b783af896d82de4d708a0c245b93eba195c
    SHA-512(M2) = 44a3297caa800e006c59a48d99248946a9a255687b47c0f6a0f8c49a1332cb4fbec49bac5619dbba1bff5d83b0c55438b2c1d900a2bc4146e6f4c4afa7bb41ff


PART 4: HMAC-BASED MESSAGE AUTHENTICATION


```python
hmac_key = b"WQD7010-2026"
hmac_tag = hmac.new(hmac_key, ciphertext, sha256).hexdigest()
print("HMAC(original ciphertext) =", hmac_tag)

modified_ct = bytearray(ciphertext)
modified_ct[0] ^= 0x01
new_hmac = hmac.new(hmac_key, bytes(modified_ct), sha256).hexdigest()

print("Modified ciphertext =", bytes(modified_ct).hex())
print("HMAC(modified ciphertext) =", new_hmac)
print("Verification(original) =", hmac.compare_digest(hmac_tag, hmac.new(hmac_key, ciphertext, sha256).hexdigest()))
print("Verification(modified) =", hmac.compare_digest(hmac_tag, hmac.new(hmac_key, bytes(modified_ct), sha256).hexdigest()))
```

    HMAC(original ciphertext) = b67c2861588ba802cd3853bbf6dba1c90983097a7406f63118751e098cfdd78a
    Modified ciphertext = 2e6ca67690f03662df9a36aaaf0fc718987eec48f3c097f8ddd2ae19
    HMAC(modified ciphertext) = 2b15c2d91619dd2e479ac480209e85d946e30c967fbd42bd948f7e13e9b54691
    Verification(original) = True
    Verification(modified) = False


PART 4: HMAC-BASED MESSAGE AUTHENTICATION


```python
import hmac
import hashlib
hmac_key = b"WQD7010-2026"
original_ciphertext = b"2f6ca67690f03662df9a36aaaf0fc718987eec48f3c097f8ddd2ae19"
modified_ciphertext = b"2e6ca67690f03662df9a36aaaf0fc718987eec48f3c097f8ddd2ae19"
hmac_original = hmac.new(hmac_key, original_ciphertext, hashlib.sha256).hexdigest()
hmac_modified = hmac.new(hmac_key, modified_ciphertext, hashlib.sha256).hexdigest()
verify_original = hmac.compare_digest(
    hmac_original,
    hmac.new(hmac_key, original_ciphertext, hashlib.sha256).hexdigest()
)
verify_modified = hmac.compare_digest(
    hmac_original,
    hmac.new(hmac_key, modified_ciphertext, hashlib.sha256).hexdigest()
)
# Summary
print("PART 4: HMAC-SHA256 Message Authentication")
print(f"HMAC Key              : {hmac_key.decode()}")
print(f"Original Ciphertext   : {original_ciphertext.decode()}")
print(f"HMAC (Original)       : {hmac_original}")
print(f"Modified Ciphertext   : {modified_ciphertext.decode()}")
print(f"HMAC (Modified)       : {hmac_modified}")
print()

print("VERIFICATION RESULTS")
print(f"Verification (Original) : {verify_original}")
print(f"Verification (Modified) : {verify_modified}")
print(f"Tags Match?             : {hmac_original == hmac_modified}")
```

    PART 4: HMAC-SHA256 Message Authentication
    HMAC Key              : WQD7010-2026
    Original Ciphertext   : 2f6ca67690f03662df9a36aaaf0fc718987eec48f3c097f8ddd2ae19
    HMAC (Original)       : 6baed5888cadebcc6e52fe8486aafc2bdf313bcfa6040a2c39122ac77590a832
    Modified Ciphertext   : 2e6ca67690f03662df9a36aaaf0fc718987eec48f3c097f8ddd2ae19
    HMAC (Modified)       : 79a8219d00598020a07c7301ee3403e56a811b8128e44bae9507a6e5f752f9cc
    
    VERIFICATION RESULTS
    Verification (Original) : True
    Verification (Modified) : False
    Tags Match?             : False


PART 5: DIGITAL SIGNATURE VERIFICATION


```python
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
import hashlib

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)
public_key = private_key.public_key()
message = b"TRANSFER RM5000 TO ACCOUNT B"
sha256_digest = hashlib.sha256(message).hexdigest()

print(f"\nOriginal Message     : {message.decode()}")
print(f"SHA-256 Digest       : {sha256_digest}")
signature = private_key.sign(
    message,
    padding.PKCS1v15(),
    hashes.SHA256()
)
print(f"\nSignature (hex)      : {signature.hex()}")
```

    
    Original Message     : TRANSFER RM5000 TO ACCOUNT B
    SHA-256 Digest       : 22da5fad674d60c2a856f6c49c5f7b5fe20e258bbfbe10c2ced1d18f56703c4e
    
    Signature (hex)      : 2b59af65849a70373c0b22ffe89bc91d7848bcfebd08401936df136253b58c7d9afcbf9b6ffcb8a2337b3f73837b1141e85d773e22485d9b829f5288c844d2308c48976021c0a9bb50ec1d520049264d11886fd59ecfa1dc21a1d0f2d7a88ba57fa4e606a1f3df19ad224be0bfaebb51fafabd1a36526233d8e9142720e34878362b8e3abb69b322d1b9114369964708aee1ca7b28e70d94ba0a4ee6ee1a3a64a5b8d9d6286b0df7ac0bcac548182e36a84af1abebc9443441f1eb51b71c51879b83ee0bc88a6a6be1b99488270001511e53da10c762d68918f31c8cbea4f08ea5ba35634debd7f26b7eeb4045d2265c30c32aa46d682604969522df27940693



```python
print("Verification of original message")
try:
    public_key.verify(
        signature,
        message,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    print(f"Message              : {message.decode()}")
    print(f"Verification Result  : True")
    print(f"Status               : Signature is VALID")
except Exception as e:
    print(f"Verification Result  : False")
    print(f"Status               : Signature is INVALID")

modified_message = b"TRANSFER RM9000 TO ACCOUNT B"
modified_digest = hashlib.sha256(modified_message).hexdigest()
print("\n")
print("Verification of modified message")
try:
    public_key.verify(
        signature,
        modified_message,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    print(f"Message              : {modified_message.decode()}")
    print(f"Verification Result  : True")
    print(f"Status               : Signature is VALID")
except Exception as e:
    print(f"Message              : {modified_message.decode()}")
    print(f"SHA-256 Digest       : {modified_digest}")
    print(f"Verification Result  : False")
    print(f"Status               : Signature is INVALID - Tampered message detected")
```

    Verification of original message
    Message              : TRANSFER RM5000 TO ACCOUNT B
    Verification Result  : True
    Status               : Signature is VALID
    
    
    Verification of modified message
    Message              : TRANSFER RM9000 TO ACCOUNT B
    SHA-256 Digest       : efe0ac2e2e63912757a0f30596fbf3ebf241e80091b1056b3ba4fb0e3ef8ead8
    Verification Result  : False
    Status               : Signature is INVALID - Tampered message detected



```python
print("SUMMARY")

print(f"{'Item':<35} {'Value'}")

print(f"{'Original Message':<35} {message.decode()}")
print(f"{'SHA-256 (Original)':<35} {sha256_digest}")
print(f"{'Modified Message':<35} {modified_message.decode()}")
print(f"{'SHA-256 (Modified)':<35} {modified_digest}")
print(f"{'Verification (Original)':<35} True")
print(f"{'Verification (Modified)':<35} False")
print(f"{'Non-repudiation':<35} Supported via private key control")
```

    SUMMARY
    Item                                Value
    Original Message                    TRANSFER RM5000 TO ACCOUNT B
    SHA-256 (Original)                  22da5fad674d60c2a856f6c49c5f7b5fe20e258bbfbe10c2ced1d18f56703c4e
    Modified Message                    TRANSFER RM9000 TO ACCOUNT B
    SHA-256 (Modified)                  efe0ac2e2e63912757a0f30596fbf3ebf241e80091b1056b3ba4fb0e3ef8ead8
    Verification (Original)             True
    Verification (Modified)             False
    Non-repudiation                     Supported via private key control



```python

```
