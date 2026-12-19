# AES-GCM research report

**Advanced Encryption Standard in Galois/Counter Mode**

CipherMentis Core · `cm-aesgcm` · 11 December 2026 · Crate notes updated 12 December 2026

## What AES-GCM is

AES-GCM is a symmetric authenticated encryption with associated data (AEAD) scheme. The sender uses a shared AES key, a nonce (called an IV in the standard), plaintext, and optional associated data to produce ciphertext and an authentication tag. The recipient uses the same key, nonce, and associated data to authenticate and decrypt the ciphertext. FIPS 197 defines AES, and NIST SP 800-38D defines GCM. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) · [SP 800-38D, §§3 and 5.2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

## Purpose

AES-GCM protects a payload from disclosure and detects changes to the payload and any associated data. A protocol can transmit a record header in the clear and supply its exact bytes as associated data, so the receiver can read the header and authenticate it with the payload. The protocol supplies key establishment, peer authentication, and any replay protection. [SP 800-38D, §5.2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) · [RFC 5116, §2](https://www.rfc-editor.org/rfc/rfc5116.html#section-2)

## The problem and how AES-GCM addresses it

**The problem.** An observer should learn as little as possible about the payload, and a recipient should be able to detect tampering. Counter-mode encryption on its own is malleable. An attacker can flip ciphertext bits to change the corresponding plaintext bits. [SP 800-38A, §6.5 and Appendix D](https://csrc.nist.gov/pubs/sp/800/38/a/final)

**The approach.** GCM uses AES in counter mode for confidentiality and a polynomial hash called GHASH for authentication. It binds the ciphertext, associated data, and their lengths into a tag masked with an AES block derived from the nonce. The encryption operation requires a unique nonce for every message under a given key. [SP 800-38D, §§6–8](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

## Algorithm

The steps below illustrate the 96-bit nonce and 128-bit tag used by the AES-GCM profiles in RFC 5116. Let `A` denote the associated data, `E_K(X)` AES block encryption with key `K`, and `‖` concatenation. [SP 800-38D, §§5.2 and 7](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) · [RFC 5116, §§5.1–5.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1)

### 1. Key and nonce setup

The parties share a high-entropy AES key `K` of 128, 192, or 256 bits. GCM derives the hash subkey `H = E_K(0¹²⁸)`. For each encryption with a 96-bit nonce `N`, it sets the pre-counter block `J₀ = N ‖ 0x00000001`. The first payload counter is `inc32(J₀)`. The sender needs a nonce allocation scheme that preserves uniqueness across restarts and across all encryptors using `K`. [FIPS 197, §5](https://csrc.nist.gov/pubs/fips/197/final) · [SP 800-38D, §§7.1 and 8](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=23)

### 2. Authenticated encryption (`Encrypt`)

`inc32` increments the low 32 bits modulo `2³²` and leaves the upper bits intact. GCM encrypts successive counter blocks and XORs the resulting keystream with plaintext `P` to produce ciphertext `C`. The final block uses only as much keystream as it needs. To compute `S`, GHASH takes `A` and `C`, each zero-padded to a multiple of 128 bits, followed by their original bit lengths as two 64-bit big-endian integers. With a full-length tag, GCM returns `C` and `T = E_K(J₀) ⊕ S`. [SP 800-38D, §§6.2–6.5 and Algorithm 4](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=18)

### 3. Authenticated decryption (`Decrypt`)

The recipient checks the input lengths, reconstructs `J₀`, and recomputes the tag from the received ciphertext and associated data. The decryption operation returns plaintext only when the tags match and returns failure otherwise. Implementations should compare tags in constant time. The counter-mode operation uses AES encryption in both directions. [SP 800-38D, Algorithm 5](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=25) · [RFC 5116, §2.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-2.2)

### Why authenticated decryption works

The same key and nonce reproduce the same keystream, and XOR cancels when applied twice. GHASH folds 128-bit blocks using multiplication in `GF(2¹²⁸)`. It binds the clear header and ciphertext to the same tag, and the length fields distinguish their boundaries in the padded input. The recipient authenticates the exact associated data and ciphertext it received. [SP 800-38D, §§6–7 and Appendix B](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

```text
Encryption   C = P ⊕ keystream
Decryption   P = C ⊕ keystream
Full tag     T = E_K(J₀) ⊕ GHASH_H(pad(A) ‖ pad(C) ‖ bitlen(A) ‖ bitlen(C))
```

## Samples

### Encrypt a payload with a clear header

The sender and recipient already share `K`. The sender allocates a fresh nonce and sends it with the header, ciphertext, and tag. Both sides use the encoded header as `A`. The receiver rejects a modified header unless it produces a matching tag. The wire format defines the field order and lengths. [RFC 5116, §§2.1–2.3](https://www.rfc-editor.org/rfc/rfc5116.html#section-2.1) · [SP 800-38D, Appendix B](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=34)

```text
Sender                                  Recipient
Encrypt(K, N, header, payload) → C, T
              N, header, C, T ────────▶ Decrypt(K, N, header, C, T) → payload or failure
```

### Published known-answer tests

NIST’s example values give the complete inputs and outputs for each AES key size. Example 4 in each group uses the same 12-byte nonce, 64 bytes of plaintext, and 64 bytes of associated data. The expected full tags are shown below. The keys and nonce are fixed test inputs. [NIST AES-GCM example values](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)

```text
AES-128-GCM (example 4)  T = 64C0232904AF398A5B67C10B53A5024D
AES-192-GCM (example 4)  T = 3B9153B4E7318A5F3BBEAC108F8A8EDB
AES-256-GCM (example 4)  T = C06D76F31930FEF37ACAE23ED465AE62
```

OpenSSL 3.5.9 reproduced all three ciphertexts and tags byte for byte, recovered the original plaintexts, and rejected a one-bit change to the associated data in each case. [OpenSSL AEAD interface](https://docs.openssl.org/3.5/man3/EVP_EncryptInit/#aead-interface)

## Usage

**TLS 1.3.** The `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` suites use AES-GCM for record protection. TLS authenticates the ciphertext record header as associated data. It derives each record’s nonce from the per-direction write IV and record sequence number and specifies when traffic keys need to change. [RFC 9846, §§5.2–5.5 and Appendix B.4](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.2)

**Encrypted messages and files.** CMS authenticated-enveloped-data can use AES-GCM to encrypt and authenticate content. The CMS envelope carries the nonce and authentication tag alongside the encrypted content and recipient information. RFC 5084 defaults to a 12-byte tag when its length is omitted. To use this crate’s 16-byte tag in CMS, encode the tag length explicitly and use a 12-byte nonce. [RFC 5084, §§2–3](https://www.rfc-editor.org/rfc/rfc5084.html#section-2) · [RFC 9936, Appendix C](https://www.rfc-editor.org/rfc/rfc9936.html#appendix-C)

## Security levels

The AES suffix is the key length in bits. All three versions have 128-bit blocks. The table uses the 96-bit nonce and full 128-bit tag for comparison. RFC 5116 defines profiles for the 128- and 256-bit keys, and SP 800-38D also allows GCM with AES-192. [FIPS 197, §5 and Table 3](https://csrc.nist.gov/pubs/fips/197/final) · [SP 800-38D, §§5.1 and 5.2.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) · [RFC 5116, §§5.1–5.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1)

| Set | Key (bytes) | AES block (bytes) | Nonce (bytes) | Tag (bytes) |
| --- | ---: | ---: | ---: | ---: |
| AES-128-GCM | 16 | 16 | 12 | 16 |
| AES-192-GCM | 24 | 16 | 12 | 16 |
| AES-256-GCM | 32 | 16 | 12 | 16 |

The published GCM standard limits plaintext to `2³⁹ − 256` bits per invocation (`2³⁶ − 32` bytes). Protocols also set per-key limits based on the volume of data and acceptable authentication failure probability. That probability depends on tag length, message length, and the number of forgery attempts. A larger AES key raises the cost of exhaustive key search while the full tag stays 128 bits. [SP 800-38D, §5.2.1.1 and Appendix B](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) · [RFC 9846, §5.5](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.5)

## Threats and assumptions

**Nonce reuse.** Encrypting twice with the same key and nonce repeats the keystream. A recipient may use the original nonce to decrypt the same record again. Different plaintexts can lose confidentiality, and changing either the plaintext or associated data can compromise authentication. Nonce allocation must account for concurrent senders, crashes, and restored state. SP 800-38D §8.3 caps encryption at `2³²` invocations per key across all devices and IV lengths when using the random-bit-generator-based IV construction or deterministic IVs of a length other than 96 bits. With exclusively deterministic 96-bit IVs, the invocation-field size and protocol limits govern key use. [SP 800-38D, §8 and Appendix A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=26) · [RFC 5116, §5.1.1](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1.1)

**Tag length and replay.** Shorter tags make forgery more likely, and SP 800-38D fixes the tag length for each key. An application can receive a replay with a valid tag. TLS derives nonces from implicit sequence numbers to protect ordered records within a connection. TLS 1.3 early data (0-RTT) has separate replay risks across connections. [SP 800-38D, §5.2.1.2 and Appendices B–D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=17) · [RFC 9846, §5.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.3) · [RFC 9846, §8](https://www.rfc-editor.org/rfc/rfc9846.html#section-8)

**Key exposure and side channels.** A party that obtains the AES key can decrypt recorded traffic under that key and produce valid tags. AES, GHASH, and the tag comparison need implementations that avoid leaking secrets through timing or memory access patterns. Authenticated decryption must withhold plaintext from callers until the tag passes. [SP 800-38D, §§5.1 and 7.2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) · [NIST IR 8319, §3](https://nvlpubs.nist.gov/nistpubs/ir/2021/NIST.IR.8319.pdf)

## Documented attacks and exploits

**Nonce reuse in deployed TLS 1.2 stacks.** RFC 9325 records deployments that reused AES-GCM nonces and thereby put confidentiality and record authentication at risk. TLS 1.3 specifies a sequence-number-based per-record nonce. [RFC 9325, §7.2.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-7.2.1) · [RFC 9846, §5.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.3)

**Cache timing against table-based AES.** NIST’s review of AES describes key recovery in implementations where secret-dependent lookup tables exposed timing information. Dedicated AES instructions can avoid those table accesses. The GHASH and tag comparison paths still need separate review. [NIST IR 8319, §3](https://nvlpubs.nist.gov/nistpubs/ir/2021/NIST.IR.8319.pdf)

## Standard errata and CipherMentis crate status

The 2023 update to FIPS 197 made editorial changes to the AES standard. The published SP 800-38D allows 32- and 64-bit tags for certain applications under Appendix C’s tighter limits. In its June 2026 pre-draft notice for Rev. 1, NIST announced plans to remove tags shorter than 96 bits and asked for feedback on variable-length IVs. [FIPS 197 update](https://csrc.nist.gov/pubs/fips/197/final) · [SP 800-38D, §5.2.1.2 and Appendix C](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=17) · [SP 800-38D Rev. 1 pre-draft notice](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd)

RFC 5116 §5.1 lists a plaintext maximum of `2³⁶ − 31` bytes for its AES-GCM profiles. SP 800-38D §5.2.1.1 gives `2³⁶ − 32` bytes, the limit used in this report. The NIST limit corresponds to the `2³² − 2` payload blocks available with the 96-bit nonce construction. [RFC 5116, §5.1](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1) · [SP 800-38D, §§5.2.1.1 and 7.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=16)

`cm-aesgcm` is a dependency-free `no_std` Rust crate. The modules `aes_128_gcm`, `aes_192_gcm`, and `aes_256_gcm` expose key, nonce, and tag types with one shared API. They share the AES and GCM code. The crate uses the 96-bit IV length recommended by SP 800-38D and fixes the tag at 128 bits, the longest length the standard permits. Messages may be up to `2³⁶ − 32` bytes and associated data up to `2⁶¹ − 1` bytes. The caller supplies the cryptographic random-bit generator for random keys and nonces. [SP 800-38D, §5.2.1.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=16)

The crate computes the AES S-box with a fixed circuit of logic gates and uses masks for GHASH multiplication. Its tag comparison processes all 16 bytes before deciding whether to decrypt. Decryption checks the tag first and preserves the input buffer on failure. The compiled code’s timing behavior has not been measured. The AES implementation is portable software and does not use hardware AES instructions.

The `Tag` type carries `#[must_use]`. Discarding a successful `encrypt(...)?` result triggers Rust’s default lint. The caller must keep the tag and allocate a fresh nonce for each encryption under a key. The [payload example](../../../docs/integration.md#payload-management) checks sender identity and rejects repeated sequence numbers separately.

The crate’s Rust tests cover 2,250 NIST CAVP AES-GCM cases with 96-bit IVs and 128-bit tags across the three key sizes, including 577 changed inputs that decryption must reject. They also cover 2,138 NIST ACVP AES block-cipher cases and the FIPS 197 examples. The crate reproduces the three Example 4 tags above byte for byte. The crate’s changelog records a separate comparison with OpenSSL 4.0.3 in which all 900 random cases matched.

## References

- NIST (2023). *Advanced Encryption Standard (AES)*. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final)
- NIST (2001). Block cipher modes, including counter mode. [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final)
- Dworkin (2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- NIST (2026). Second pre-draft call for comments on GCM and GMAC. [SP 800-38D Rev. 1](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd)
- NIST. Test inputs and outputs for all three AES key sizes. [AES-GCM example values](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)
- NIST (2021). *Review of the Advanced Encryption Standard*. [NIST IR 8319](https://csrc.nist.gov/pubs/ir/8319/final)
- OpenSSL Project. Authenticated encryption and decryption interface. [OpenSSL 3.5 documentation](https://docs.openssl.org/3.5/man3/EVP_EncryptInit/#aead-interface)
- IETF (2008). An interface and algorithms for authenticated encryption. [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html)
- IETF (2007). Use of AES-CCM and AES-GCM in CMS. [RFC 5084](https://www.rfc-editor.org/rfc/rfc5084.html)
- IETF (2022). Recommendations for secure use of TLS and DTLS. [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html)
- IETF (2026). *The Transport Layer Security (TLS) Protocol Version 1.3*. [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html)
- IETF (2026). Use of ML-KEM in CMS, with an AES-GCM example. [RFC 9936, Appendix C](https://www.rfc-editor.org/rfc/rfc9936.html#appendix-C)
