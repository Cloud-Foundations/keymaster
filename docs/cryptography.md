# Cryptography in Keymaster

Keymaster project uses cryptography in many places. Given recent work and [advisories][NSA Advisory Dec 2026] 
is worth documenting how we use assymetric cryptography and what are we doing and planning to do. This document currently will not address the use of symmetric cryptography.

## Key Exchange
Keymaster uses TLS for its transport security.  Today we allow TLS 1.2 and 1.3 but with a specified list
of allowed ciphersuites and key exchange algorithms. For transport security we are focusing now only on the 
harvest now decrypt later ([HNDL][Wikipedia HNDL]) problem which for TLS means the specification of the key agreement.
We are following the latests recomendations here and preventing the raw use of ECC less than 256bit in size (this includes P-256, and X25519 ) for transport, we still use it for Hybrid key exchanges to guarantee maximum compatibility.

## Signatures and Verificaiton
There are no immediate plans to move to PQ signatures. We are following the TLS LAMP group efforts, and there is no PQ
in sight for SSH certificates (there is some limited support in current head).
We do plan to require 3k and p384 keys for our signer which signs: TLS certs, SSH certs,
and our JWT tokens. 
For our own signing operations we dont want to migrate too quickly to larger keys as this has performance implicaitons.
The performance impact is notable in specially for yubikeys and remote signers. 

As support for ML-DSA becomes more prevalent we will start with experimentation using this as the main signer. Experimental ML-DSA primary signer support is disabled by default and can be enabled via `experimental_features.allow_mldsa_as_primary_signer: true`. Only ML-DSA-65 and ML-DSA-87 are accepted as primary signers (ML-DSA-44 is rejected to stay aligned with our >=192-bit baseline). Go's `crypto/mldsa` requires seed-only PKCS#8 private keys (for example, OpenSSL `-provparam ml-dsa.output_formats=seed-only`). Golang currently has support for ML-DSA signers in x509 certificates. In ssh there is no support for ssh certificates in the current [specification](https://datatracker.ietf.org/doc/html/draft-miller-ssh-cert-01). However the latest build does contain support for " mldsa44-ed25519|mldsa87-p384". Which differs from the raw mldsa support on golang x509. We use `golang.org/x/crypto` `v0.62.0`, but `/public/sshca` skips standalone ML-DSA public keys because OpenSSH uses composite schemes (`ssh-mldsa44-ed25519` / `ssh-mldsa87-p384`) rather than standalone `ssh-mldsa-65`/`ssh-mldsa-87` (and `ssh-mldsa87-p384` is not yet implemented in `x/crypto/ssh`, Go issue #83733). 

At the server side we will stop allowing certificates with P-256 public keys in the near future. Deprecation of Ed25519 as signer is planned on early 2027.


## Data encryption
Today we only use RSA (RSA-OAEP) encryption to protect our TOTP seeds from the Database administrators. ML-DSA (FIPS 204) is a signature-only algorithm and cannot be used for TOTP seed encryption, so an ML-DSA-only signer cannot support TOTP. We want to change this scheme into a symmetric scheme, but that is still in the long term planning as there is not even a design yet.


## References

1. [NSA Advisory Dec 2026](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
2. [Wikipedia HNDL](https://en.wikipedia.org/wiki/Harvest_now,_decrypt_later)
3. [ssh ML-DSA](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-08)
4. [ssh certs](https://datatracker.ietf.org/doc/html/draft-miller-ssh-cert-01)

