#include "common.h"
#include <iostream>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/evp.h>

std::string aes_key = "ThisIsASecretKeyThatIs32BytesLong!!"; // 32-byte key for AES-256

void handleErrors() {
    std::cerr << "Error: Failed to initialize OpenSSL." << std::endl;
    exit(EXIT_FAILURE);
}

void encryptMessage(const std::string& plaintext, unsigned char* ciphertext, int* ciphertext_len, unsigned char* iv) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        handleErrors();
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
                           reinterpret_cast<const unsigned char*>(aes_key.c_str()), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        handleErrors();
    }

    int len = 0;
    *ciphertext_len = 0;

    if (EVP_EncryptUpdate(ctx, ciphertext, &len,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        handleErrors();
    }
    *ciphertext_len = len;

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        handleErrors();
    }
    *ciphertext_len += final_len;

    EVP_CIPHER_CTX_free(ctx);
}

void decryptMessage(EVP_CIPHER_CTX* ctx, const unsigned char* encryptedData, int encryptedLen, const unsigned char* aesKey, const unsigned char* iv, unsigned char* decryptedBuffer) {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, aesKey, iv) != 1) {
        handleErrors();
    }

    int decryptedLen = 0;
    if (EVP_DecryptUpdate(ctx, decryptedBuffer, &decryptedLen, encryptedData, encryptedLen) != 1) {
        handleErrors();
    }

    int finalDecryptedLen = 0;
    if (EVP_DecryptFinal_ex(ctx, decryptedBuffer + decryptedLen, &finalDecryptedLen) != 1) {
        handleErrors();
    }

    decryptedLen += finalDecryptedLen;

    decryptedBuffer[decryptedLen] = '\0';
}
