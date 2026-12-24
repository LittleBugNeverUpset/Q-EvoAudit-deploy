# LORO paired diagnostics

> Folds: 19; same-session controls complete: 19/19
> Asset-triggered tickets: 172; route execution tickets: 50 (29.07%)
> Under-resolution: 53; family available/retrieved/injected: 5/2/2 (recall 3.77%); under route tickets: 2
> Asset-attributable joint gain/loss: 1/1; untouched outcome drift: 0
> Asset-attributable correct gain/loss: 0/4

| fold | control | triggered | route tickets | under | family avail/retr/inj | under route | correct g/l | joint g/l | untouched drift | repeats |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| fold_01_exp_apache_commons_codec | True | 1 | 0 | 4 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_02_exp_apache_shiro | True | 4 | 2 | 2 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_03_exp_aws_encryption_sdk_java | True | 8 | 2 | 3 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_04_exp_aws_encryption_sdk_python | True | 5 | 5 | 5 | 1/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_05_exp_bc_java | True | 9 | 5 | 3 | 0/0/0 | 0 | 0/1 | 1/0 | 0 | True/True |
| fold_06_exp_django | True | 5 | 0 | 6 | 1/1/1 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_07_exp_netty | True | 1 | 1 | 2 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_08_exp_pyca_cryptography | True | 12 | 3 | 2 | 1/1/1 | 0 | 0/1 | 0/1 | 0 | True/True |
| fold_09_exp_tink_java | True | 6 | 3 | 3 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_10_exp_tink_py | True | 36 | 14 | 3 | 0/0/0 | 1 | 0/2 | 0/0 | 0 | True/True |
| fold_11_seed_pyjwt | True | 31 | 1 | 0 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_12_seed_python_ecdsa | True | 13 | 1 | 2 | 2/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_13_seed_python_rsa | True | 11 | 3 | 0 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | False/False |
| fold_14_unseen_javacard_fido2 | True | 6 | 0 | 3 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_15_unseen_jeap_crypto | True | 6 | 2 | 1 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_16_unseen_jwskate | True | 14 | 6 | 0 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_17_unseen_kafka_e2ee | True | 2 | 0 | 0 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | False/True |
| fold_18_unseen_python_jose | True | 0 | 0 | 12 | 0/0/0 | 0 | 0/0 | 0/0 | 0 | True/True |
| fold_19_unseen_spring_ruoyi | True | 2 | 2 | 2 | 0/0/0 | 1 | 0/0 | 0/0 | 0 | True/True |

## Target families

| family | under tickets | repos | available | retrieved | injected | route | correct g/l | joint g/l |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| HMAC|Test_Vector | 12 | 4 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| MD5|Password_Hashing | 5 | 2 | 1 | 1 | 1 | 0 | 0/0 | 0/0 |
| ECDSA|Test_Vector | 4 | 10 | 3 | 1 | 1 | 0 | 0/0 | 0/0 |
| AES|Test_Vector | 3 | 6 | 0 | 0 | 0 | 1 | 0/0 | 0/0 |
| HKDF|Data_At_Rest_Encryption | 3 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| MD5|Test_Vector | 3 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ML-KEM|Key_Exchange | 3 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-512|Cache_Key | 3 | 2 | 1 | 0 | 0 | 0 | 0/0 | 0/0 |
| AES|Data_At_Rest_Encryption | 2 | 4 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| Argon2|Password_Hashing | 2 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| RSA|Capability_Probe | 2 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ChaCha20|Data_In_Transit_Encryption | 1 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ECDH|Key_Exchange | 1 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ECDSA|Key_Exchange | 1 | 3 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| Ed25519|Authentication_Signature | 1 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| HMAC|Authentication_Signature | 1 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| MD5|Non_Security_Checksum | 1 | 1 | 0 | 0 | 0 | 1 | 0/0 | 0/0 |
| PBKDF2|Password_Hashing | 1 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| RSA|Test_Vector | 1 | 8 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-1|Non_Security_Checksum | 1 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-512|Token_Signing | 1 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SLH-DSA|Authentication_Signature | 1 | 2 | 0 | 0 | 0 | 0 | 0/1 | 1/0 |
| AES|Capability_Probe | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| AES|Data_In_Transit_Encryption | 0 | 3 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| AES|Key_Exchange | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| Argon2|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ChaCha20|Capability_Probe | 0 | 2 | 0 | 0 | 0 | 0 | 0/1 | 0/1 |
| ChaCha20|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ECDSA|Authentication_Signature | 0 | 5 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| Ed25519|Test_Vector | 0 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| Ed448|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| HKDF|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| HMAC|Data_At_Rest_Encryption | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| HMAC|Token_Signing | 0 | 3 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| Hybrid|Capability_Probe | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| Hybrid|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ML-DSA|Authentication_Signature | 0 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ML-DSA|Capability_Probe | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| ML-DSA|Test_Vector | 0 | 3 | 0 | 0 | 0 | 0 | 0/1 | 0/0 |
| ML-KEM|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| PBKDF2|Test_Vector | 0 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| RSA|Authentication_Signature | 0 | 2 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| RSA|Data_At_Rest_Encryption | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| RSA|Key_Exchange | 0 | 4 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-1|Test_Vector | 0 | 3 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-256|Authentication_Signature | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-256|Test_Vector | 0 | 5 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-384|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SHA-512|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| SLH-DSA|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| X25519|Capability_Probe | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| X25519|Key_Exchange | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| X25519|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| bcrypt|Password_Hashing | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| scrypt|Password_Hashing | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
| scrypt|Test_Vector | 0 | 1 | 0 | 0 | 0 | 0 | 0/0 | 0/0 |
