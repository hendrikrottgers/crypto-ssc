package ssc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
)

func encrypt(text, key string) (string, error) {
	// convert string to bytes
	textByte, keyByte := []byte(text), []byte(key)
	if len(keyByte) != 16 && len(keyByte) != 24 && len(keyByte) != 32 {
		return "", errors.New("key must be 16, 24 or 32 bytes long")
	}

	block, err := aes.NewCipher(keyByte)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, textByte, nil)
	return hex.EncodeToString(ciphertext), nil
}

func decrypt(ciphertextHex, key string) (string, error) {
	// convert string to bytes
	ciphertextHexByte, keyByte := []byte(ciphertextHex), []byte(key)
	if len(keyByte) != 16 && len(keyByte) != 24 && len(keyByte) != 32 {
		return "", errors.New("key must be 16, 24 or 32 bytes long")
	}
	ciphertext, err := hex.DecodeString(string(ciphertextHexByte))
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(keyByte)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}
