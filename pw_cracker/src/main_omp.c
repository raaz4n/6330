/*
 * OpenMP-parallel MD5/SHA-1 password cracker: brute-force + dictionary modes.
 *
 * Built directly on main.c's design: each brute-force guess is addressed by
 * a single index (index_to_guess), so the only real change here is wrapping
 * the index loop in `#pragma omp parallel for`. Everything else (hashing,
 * comparison, CSV logging) is identical to the sequential version, which is
 * exactly the point -- it isolates how much of the speedup comes from
 * threading alone.
 *
 * Note on MSVC: cl.exe's /openmp flag only implements OpenMP 2.0, which is
 * picky about loop variable types and doesn't reliably support `reduction`
 * on 64-bit counters across all versions. To sidestep that entirely, each
 * thread accumulates its own guess count in a private slot of an array
 * (indexed by thread id) instead of using reduction/atomic -- guaranteed to
 * compile and guaranteed correct, no OpenMP-version guessing games.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <omp.h>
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
                        long long guesses, double elapsed, int found, const char *plaintext) {
    FILE *f = fopen("results.csv", "a");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    if (size == 0) {
        fprintf(f, "mode,hashtype,param,guesses_tried,elapsed_sec,hashes_per_sec,found,plaintext\n");
    }
    double hps = (elapsed > 0) ? (double)guesses / elapsed : 0.0;
    fprintf(f, "%s,%s,%s,%lld,%.6f,%.2f,%d,%s\n",
            mode, hashtype, param, guesses, elapsed, hps, found,
            found ? plaintext : "");
    fclose(f);
}

/* Shared across threads; only ever flipped 0->1, read-mostly, so a plain
   volatile int is fine here -- no thread will miss the transition for long
   enough to matter at hashing speeds. */
static volatile int g_found_flag = 0;
static char g_found_plaintext[256] = {0};

int main(int argc, char **argv) {
    if (argc < 4) {
        printf("Usage:\n");
        printf("  %s <md5|sha1> <target_hash_hex> dict <wordlist_file> [threads]\n", argv[0]);
        printf("  %s <md5|sha1> <target_hash_hex> brute <min_len> <max_len> <charset> [threads]\n", argv[0]);
        printf("\n[threads] is optional; defaults to all available cores.\n");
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
    long long guesses_tried = 0;
    char param_desc[256] = {0};

    int max_threads = omp_get_max_threads();

    if (strcmp(mode, "dict") == 0) {
        if (argc < 5) { printf("dict mode needs a wordlist file\n"); return 1; }
        if (argc >= 6) {
            int t = atoi(argv[5]);
            if (t > 0) { omp_set_num_threads(t); max_threads = t; }
        }

        FILE *wf = fopen(argv[4], "r");
        if (!wf) { printf("Could not open wordlist: %s\n", argv[4]); return 1; }

        /* Load the whole wordlist first -- file I/O has to stay sequential,
           only the hashing/comparison loop gets parallelized. */
        int capacity = 1024, count = 0;
        char **words = (char **)malloc((size_t)capacity * sizeof(char *));
        char line[256];
        while (fgets(line, sizeof(line), wf)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (len == 0) continue;
            if (count >= capacity) {
                capacity *= 2;
                words = (char **)realloc(words, (size_t)capacity * sizeof(char *));
            }
            words[count] = (char *)malloc(len + 1);
            memcpy(words[count], line, len + 1);
            count++;
        }
        fclose(wf);

        long long *thread_counts = (long long *)calloc((size_t)max_threads, sizeof(long long));

        double start = now_seconds();

        int i;
        #pragma omp parallel for schedule(static)
        for (i = 0; i < count; i++) {
            if (g_found_flag) continue;

            int tid = omp_get_thread_num();
            unsigned char digest[20];
            compute_hash(ht, words[i], digest);
            thread_counts[tid]++;

            if (hashes_equal(ht, digest, target)) {
                #pragma omp critical
                {
                    if (!g_found_flag) {
                        g_found_flag = 1;
                        strncpy(g_found_plaintext, words[i], sizeof(g_found_plaintext) - 1);
                    }
                }
            }
        }

        double elapsed = now_seconds() - start;
        for (int i = 0; i < max_threads; i++) guesses_tried += thread_counts[i];

        for (int i = 0; i < count; i++) free(words[i]);
        free(words);
        free(thread_counts);

        snprintf(param_desc, sizeof(param_desc), "dict:%s:threads=%d", argv[4], max_threads);

        printf("\n=== Result ===\n");
        if (g_found_flag) printf("FOUND: \"%s\"\n", g_found_plaintext);
        else printf("Not found in wordlist.\n");
        printf("Threads used:    %d\n", max_threads);
        printf("Guesses tried:   %lld\n", guesses_tried);
        printf("Elapsed time:    %.4f sec\n", elapsed);
        printf("Hashes/second:   %.2f\n", (elapsed > 0) ? (double)guesses_tried / elapsed : 0.0);

        log_result("dict-omp", argv[1], param_desc, guesses_tried, elapsed, g_found_flag, g_found_plaintext);
        printf("\nLogged to results.csv\n");

    } else if (strcmp(mode, "brute") == 0) {
        if (argc < 7) { printf("brute mode needs: min_len max_len charset\n"); return 1; }
        if (argc >= 8) {
            int t = atoi(argv[7]);
            if (t > 0) { omp_set_num_threads(t); max_threads = t; }
        }

        int min_len = atoi(argv[4]);
        int max_len = atoi(argv[5]);
        const char *charset = argv[6];
        int charset_len = (int)strlen(charset);

        long long *thread_counts = (long long *)calloc((size_t)max_threads, sizeof(long long));

        double start = now_seconds();

        for (int length = min_len; length <= max_len && !g_found_flag; length++) {
            long long total = (long long)ipow((uint64_t)charset_len, length);
            long long idx;

            #pragma omp parallel for schedule(static)
            for (idx = 0; idx < total; idx++) {
                if (g_found_flag) continue;

                int tid = omp_get_thread_num();
                char guess[64];
                unsigned char digest[20];
                index_to_guess((uint64_t)idx, guess, length, charset, charset_len);
                compute_hash(ht, guess, digest);
                thread_counts[tid]++;

                if (hashes_equal(ht, digest, target)) {
                    #pragma omp critical
                    {
                        if (!g_found_flag) {
                            g_found_flag = 1;
                            strncpy(g_found_plaintext, guess, sizeof(g_found_plaintext) - 1);
                        }
                    }
                }
            }
        }

        double elapsed = now_seconds() - start;
        for (int i = 0; i < max_threads; i++) guesses_tried += thread_counts[i];
        free(thread_counts);

        snprintf(param_desc, sizeof(param_desc), "brute:%d-%d:%s:threads=%d", min_len, max_len, charset, max_threads);

        printf("\n=== Result ===\n");
        if (g_found_flag) printf("FOUND: \"%s\"\n", g_found_plaintext);
        else printf("Not found in search space.\n");
        printf("Threads used:    %d\n", max_threads);
        printf("Guesses tried:   %lld\n", guesses_tried);
        printf("Elapsed time:    %.4f sec\n", elapsed);
        printf("Hashes/second:   %.2f\n", (elapsed > 0) ? (double)guesses_tried / elapsed : 0.0);

        log_result("brute-omp", argv[1], param_desc, guesses_tried, elapsed, g_found_flag, g_found_plaintext);
        printf("\nLogged to results.csv\n");

    } else {
        printf("Unknown mode: %s (use 'dict' or 'brute')\n", mode);
        return 1;
    }

    return 0;
}
