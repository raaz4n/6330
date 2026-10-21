/*
 * Verifies the MD5 and SHA-1 implementations against known test vectors
 * before they get used in the actual cracker. Run this first.
 */
#include <stdio.h>
#include <string.h>
#include "md5.h"
#include "sha1.h"

typedef struct {
    const char *input;
    const char *expected_hex;
} TestVector;

static int run_md5_tests(void) {
    TestVector tests[] = {
        {"",                "d41d8cd98f00b204e9800998ecf8427e"},
        {"hello",           "5d41402abc4b2a76b9719d911017c592"},
        {"password",        "5f4dcc3b5aa765d61d8327deb882cf99"},
        {"abc",             "900150983cd24fb0d6963f7d28e17f72"},
    };
    int n = (int)(sizeof(tests) / sizeof(tests[0]));
    int all_pass = 1;

    printf("=== MD5 self-test ===\n");
    for (int i = 0; i < n; i++) {
        unsigned char digest[16];
        char hex[33];
        md5_string(tests[i].input, digest);
        md5_hash_to_hex(digest, hex);

        int pass = (strcmp(hex, tests[i].expected_hex) == 0);
        all_pass &= pass;
        printf("  \"%s\" -> %s  [%s]\n", tests[i].input, hex, pass ? "PASS" : "FAIL");
        if (!pass) printf("    expected: %s\n", tests[i].expected_hex);
    }
    return all_pass;
}

static int run_sha1_tests(void) {
    TestVector tests[] = {
        {"",                "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
        {"hello",           "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"},
        {"password",        "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"},
        {"abc",             "a9993e364706816aba3e25717850c26c9cd0d89d"},
    };
    int n = (int)(sizeof(tests) / sizeof(tests[0]));
    int all_pass = 1;

    printf("\n=== SHA-1 self-test ===\n");
    for (int i = 0; i < n; i++) {
        unsigned char digest[20];
        char hex[41];
        sha1_string(tests[i].input, digest);
        sha1_hash_to_hex(digest, hex);

        int pass = (strcmp(hex, tests[i].expected_hex) == 0);
        all_pass &= pass;
        printf("  \"%s\" -> %s  [%s]\n", tests[i].input, hex, pass ? "PASS" : "FAIL");
        if (!pass) printf("    expected: %s\n", tests[i].expected_hex);
    }
    return all_pass;
}

int main(void) {
    int md5_ok = run_md5_tests();
    int sha1_ok = run_sha1_tests();

    printf("\n=== Result ===\n");
    if (md5_ok && sha1_ok) {
        printf("All hash implementations verified correct. Safe to build the cracker on top of these.\n");
        return 0;
    } else {
        printf("One or more hash tests FAILED. Do not proceed until this is fixed.\n");
        return 1;
    }
}
