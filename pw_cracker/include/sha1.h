#ifndef SHA1_H
#define SHA1_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t state[5];
    uint32_t count[2];
    unsigned char buffer[64];
} SHA1_CTX;

void SHA1_Init(SHA1_CTX *context);
void SHA1_Update(SHA1_CTX *context, const unsigned char *data, size_t len);
void SHA1_Final(unsigned char digest[20], SHA1_CTX *context);

/* Convenience: hash a null-terminated string in one call */
void sha1_string(const char *str, unsigned char digest[20]);

/* Convert a 20-byte digest to a 40-char lowercase hex string (+ null terminator) */
void sha1_hash_to_hex(const unsigned char digest[20], char hex_out[41]);

#endif
