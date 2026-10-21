/*
 * Sequential MD5/SHA-1 password cracker: brute-force + dictionary modes.
 *
 * Brute-force guesses are generated from a 0-based index (base-N counting
 * over the charset), not nested loops. That's deliberate: it means each
 * guess is fully independent and addressable by a single integer, so the
 * OpenMP version just parallelizes the index loop, and the CUDA version
 * assigns one index per GPU thread. No restructuring needed later.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include "md5.h"
#include "sha1.h"

typedef enum { HASH_MD5, HASH_SHA1 } HashType;

static int hex_to_bytes(const char *hex, unsigned char *out, int out_len) {
    for (int i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return 0;
        out[i] = (unsigned char)byte;
    }
    return 1;
}

static void compute_hash(HashType ht, const char *guess, unsigned char *digest_out) {
    if (ht == HASH_MD5) md5_string(guess, digest_out);
    else sha1_string(guess, digest_out);
}

static int hashes_equal(HashType ht, const unsigned char *a, const unsigned char *b) {
    int len = (ht == HASH_MD5) ? 16 : 20;
    return memcmp(a, b, (size_t)len) == 0;
}

/* index -> guess string, base-N counting over charset (see header comment) */
static void index_to_guess(uint64_t index, char *out, int length, const char *charset, int charset_len) {
    for (int pos = length - 1; pos >= 0; pos--) {
        out[pos] = charset[index % (uint64_t)charset_len];
        index /= (uint64_t)charset_len;
    }
    out[length] = '\0';
}

static uint64_t ipow(uint64_t base, int exp) {
    uint64_t result = 1;
    for (int i = 0; i < exp; i++) result *= base;
    return result;
}

static double now_seconds(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void log_result(const char *mode, const char *hashtype, const char *param,
                        uint64_t guesses, double elapsed, int found, const char *plaintext) {
    FILE *f = fopen("results.csv", "a");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    if (size == 0) {
        fprintf(f, "mode,hashtype,param,guesses_tried,elapsed_sec,hashes_per_sec,found,plaintext\n");
    }
    double hps = (elapsed > 0) ? (double)guesses / elapsed : 0.0;
    fprintf(f, "%s,%s,%s,%llu,%.6f,%.2f,%d,%s\n",
            mode, hashtype, param, (unsigned long long)guesses, elapsed, hps, found,
            found ? plaintext : "");
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        printf("Usage:\n");
        printf("  %s <md5|sha1> <target_hash_hex> dict <wordlist_file>\n", argv[0]);
        printf("  %s <md5|sha1> <target_hash_hex> brute <min_len> <max_len> <charset>\n", argv[0]);
        printf("\nExample:\n");
        printf("  %s md5 5f4dcc3b5aa765d61d8327deb882cf99 dict wordlist.txt\n", argv[0]);
        printf("  %s md5 5f4dcc3b5aa765d61d8327deb882cf99 brute 1 5 abcdefghijklmnopqrstuvwxyz0123456789\n", argv[0]);
        return 1;
    }

    HashType ht;
    if (strcmp(argv[1], "md5") == 0) ht = HASH_MD5;
    else if (strcmp(argv[1], "sha1") == 0) ht = HASH_SHA1;
    else { printf("Unknown hash type: %s (use md5 or sha1)\n", argv[1]); return 1; }

    int digest_len = (ht == HASH_MD5) ? 16 : 20;
    unsigned char target[20];
    if ((int)strlen(argv[2]) != digest_len * 2 || !hex_to_bytes(argv[2], target, digest_len)) {
        printf("Target hash must be %d hex characters for %s\n", digest_len * 2, argv[1]);
        return 1;
    }

    const char *mode = argv[3];
    uint64_t guesses_tried = 0;
    int found = 0;
    char found_plaintext[256] = {0};
    char param_desc[256] = {0};

    double start = now_seconds();

    if (strcmp(mode, "dict") == 0) {
        if (argc < 5) { printf("dict mode needs a wordlist file\n"); return 1; }
        FILE *wf = fopen(argv[4], "r");
        if (!wf) { printf("Could not open wordlist: %s\n", argv[4]); return 1; }

        char line[256];
        unsigned char digest[20];
        while (fgets(line, sizeof(line), wf)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (len == 0) continue;

            compute_hash(ht, line, digest);
            guesses_tried++;

            if (hashes_equal(ht, digest, target)) {
                found = 1;
                strncpy(found_plaintext, line, sizeof(found_plaintext) - 1);
                break;
            }
        }
        fclose(wf);
        snprintf(param_desc, sizeof(param_desc), "dict:%s", argv[4]);

    } else if (strcmp(mode, "brute") == 0) {
        if (argc < 7) { printf("brute mode needs: min_len max_len charset\n"); return 1; }
        int min_len = atoi(argv[4]);
        int max_len = atoi(argv[5]);
        const char *charset = argv[6];
        int charset_len = (int)strlen(charset);

        char guess[64];
        unsigned char digest[20];

        for (int length = min_len; length <= max_len && !found; length++) {
            uint64_t total = ipow((uint64_t)charset_len, length);
            for (uint64_t idx = 0; idx < total; idx++) {
                index_to_guess(idx, guess, length, charset, charset_len);
                compute_hash(ht, guess, digest);
                guesses_tried++;

                if (hashes_equal(ht, digest, target)) {
                    found = 1;
                    strncpy(found_plaintext, guess, sizeof(found_plaintext) - 1);
                    break;
                }
            }
        }
        snprintf(param_desc, sizeof(param_desc), "brute:%d-%d:%s", min_len, max_len, charset);

    } else {
        printf("Unknown mode: %s (use 'dict' or 'brute')\n", mode);
        return 1;
    }

    double elapsed = now_seconds() - start;
    double hps = (elapsed > 0) ? (double)guesses_tried / elapsed : 0.0;

    printf("\n=== Result ===\n");
    if (found) printf("FOUND: \"%s\"\n", found_plaintext);
    else printf("Not found in search space.\n");
    printf("Guesses tried:   %llu\n", (unsigned long long)guesses_tried);
    printf("Elapsed time:    %.4f sec\n", elapsed);
    printf("Hashes/second:   %.2f\n", hps);

    log_result(mode, argv[1], param_desc, guesses_tried, elapsed, found, found_plaintext);
    printf("\nLogged to results.csv\n");

    return 0;
}
