# Simple String Crypto

## About
A simple cryptography package for strings.

## Functions
**encrypt**: Encrypts _text_ using AES-GCM with the provided _key_. Returns a hex-encoded ciphertext.
```Go
encrypt(text, key string) (string, error)
```
**decrypt**: Decrypts a hex-encoded ciphertext using AES-GCM with the provided _key_.
```Go
decrypt(ciphertextHex, key string) (string, error)
```

## Requirements
* The _key_ must be 16, 24, or 32 bytes long.
