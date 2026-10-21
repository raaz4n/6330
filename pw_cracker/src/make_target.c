/*
 * Small utility: prints the MD5 or SHA-1 hex digest of a plaintext string.
 * Use this to generate your own self-produced target hashes to crack --
 * e.g. `make_target md5 dragon` gives you a hash you know is crackable
 * via wordlist.txt, to test against.
 */
#include <stdio.h>
#include <string.h>
#include "md5.h"
#include "sha1.h"

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("Usage: %s <md5|sha1> <plaintext>\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "md5") == 0) {
        unsigned char digest[16];
        char hex[33];
        md5_string(argv[2], digest);
        md5_hash_to_hex(digest, hex);
        printf("%s\n", hex);
    } else if (strcmp(argv[1], "sha1") == 0) {
        unsigned char digest[20];
        char hex[41];
        sha1_string(argv[2], digest);
        sha1_hash_to_hex(digest, hex);
        printf("%s\n", hex);
    } else {
        printf("Unknown hash type: %s (use md5 or sha1)\n", argv[1]);
        return 1;
    }
    return 0;
}
