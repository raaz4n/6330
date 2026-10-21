#ifndef MD5_H
#define MD5_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t state[4];
    uint32_t count[2];
    unsigned char buffer[64];
} MD5_CTX;

void MD5_Init(MD5_CTX *context);
void MD5_Update(MD5_CTX *context, const unsigned char *input, size_t inputLen);
void MD5_Final(unsigned char digest[16], MD5_CTX *context);

/* Convenience: hash a null-terminated string in one call */
void md5_string(const char *str, unsigned char digest[16]);

/* Convert a 16-byte digest to a 32-char lowercase hex string (+ null terminator) */
void md5_hash_to_hex(const unsigned char digest[16], char hex_out[33]);

#endif
