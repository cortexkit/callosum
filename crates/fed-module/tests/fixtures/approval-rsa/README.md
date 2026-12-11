These synthetic RSA-2048 keys are public test material and protect nothing.
The two `pk8.der` files were generated with OpenSSL using exponent 65537 and
exported as unencrypted PKCS#8 DER. The primary key also has its public SPKI
DER alongside it. Tests load the fixed keys and sign their statements with
PKCS#1 v1.5 and SHA-256, so the signatures in the published samples reproduce.
