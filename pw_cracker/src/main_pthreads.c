/*
 * POSIX Threads (pthreads) MD5/SHA-1 password cracker: brute-force + dictionary modes.
 *
 * Built on the same design as main.c and main_omp.c: every brute-force guess
 * is addressed by a single index (index_to_guess), so the only real change
 * here is how the work is divided and run. Where main_omp.c lets the OpenMP
 * runtime schedule loop iterations automatically, this version does the
 * partitioning by hand -- exactly what pthread_create()/pthread_join() are
 * taught as in Chapter 2 (POSIX Threads Programming): each worker thread is
 * handed a disjoint, contiguous slice of the index range up front, runs it
 * independently, and the main thread joins all of them before reporting a
 * result. A pthread_mutex_t replaces OpenMP's #pragma omp critical for the
 * one piece of shared state (the first-match flag/plaintext) that multiple
 * threads could touch at once.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <pthread.h>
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
#if defined(_MSC_VER)
    /* MSVC (cl.exe) has supported C11's timespec_get since VS2015. */
    timespec_get(&ts, TIME_UTC);
#else
    /* MinGW-w64's classic MINGW64 runtime doesn't declare timespec_get,
       but winpthreads (pulled in by <pthread.h>, already required by
       this file) does provide clock_gettime, so use that instead here. */
    clock_gettime(CLOCK_REALTIME, &ts);
#endif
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

/* Shared across threads; every access that isn't the plain read of the flag
   itself goes through g_mutex, which is the pthreads equivalent of the
   #pragma omp critical section in main_omp.c. */
static volatile int g_found_flag = 0;
static char g_found_plaintext[256] = {0};
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ---- Brute-force worker ---- */
typedef struct {
    int thread_id;
    HashType ht;
    unsigned char target[20];
    int digest_len;
    uint64_t start_idx;   /* inclusive */
    uint64_t end_idx;     /* exclusive */
    int length;
    const char *charset;
    int charset_len;
    long long guesses;
} BruteArg;

static void *brute_worker(void *arg) {
    BruteArg *a = (BruteArg *)arg;
    char guess[64];
    unsigned char digest[20];

    for (uint64_t idx = a->start_idx; idx < a->end_idx; idx++) {
        if (g_found_flag) break;

        index_to_guess(idx, guess, a->length, a->charset, a->charset_len);
        compute_hash(a->ht, guess, digest);
        a->guesses++;

        if (hashes_equal(a->ht, digest, a->target)) {
            pthread_mutex_lock(&g_mutex);
            if (!g_found_flag) {
                g_found_flag = 1;
                strncpy(g_found_plaintext, guess, sizeof(g_found_plaintext) - 1);
            }
            pthread_mutex_unlock(&g_mutex);
            break;
        }
    }
    return NULL;
}

/* ---- Dictionary worker ---- */
typedef struct {
    int thread_id;
    HashType ht;
    unsigned char target[20];
    char **words;
    int word_count;
    int num_threads;   /* stride: this thread handles words[thread_id], [thread_id+num_threads], ... */
    long long guesses;
} DictArg;

static void *dict_worker(void *arg) {
    DictArg *a = (DictArg *)arg;
    unsigned char digest[20];

    for (int i = a->thread_id; i < a->word_count; i += a->num_threads) {
        if (g_found_flag) break;

        compute_hash(a->ht, a->words[i], digest);
        a->guesses++;

        if (hashes_equal(a->ht, digest, a->target)) {
            pthread_mutex_lock(&g_mutex);
            if (!g_found_flag) {
                g_found_flag = 1;
                strncpy(g_found_plaintext, a->words[i], sizeof(g_found_plaintext) - 1);
            }
            pthread_mutex_unlock(&g_mutex);
            break;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        printf("Usage:\n");
        printf("  %s <md5|sha1> <target_hash_hex> dict <wordlist_file> [threads]\n", argv[0]);
        printf("  %s <md5|sha1> <target_hash_hex> brute <min_len> <max_len> <charset> [threads]\n", argv[0]);
        printf("\n[threads] is optional; defaults to 4.\n");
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
    int num_threads = 4;

    if (strcmp(mode, "dict") == 0) {
        if (argc < 5) { printf("dict mode needs a wordlist file\n"); return 1; }
        if (argc >= 6) {
            int t = atoi(argv[5]);
            if (t > 0) num_threads = t;
        }

        FILE *wf = fopen(argv[4], "r");
        if (!wf) { printf("Could not open wordlist: %s\n", argv[4]); return 1; }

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

        if (num_threads > count && count > 0) num_threads = count;
        if (num_threads < 1) num_threads = 1;

        pthread_t *tids = (pthread_t *)malloc((size_t)num_threads * sizeof(pthread_t));
        DictArg *args = (DictArg *)malloc((size_t)num_threads * sizeof(DictArg));

        double start = now_seconds();

        for (int t = 0; t < num_threads; t++) {
            args[t].thread_id = t;
            args[t].ht = ht;
            memcpy(args[t].target, target, (size_t)digest_len);
            args[t].words = words;
            args[t].word_count = count;
            args[t].num_threads = num_threads;
            args[t].guesses = 0;
            pthread_create(&tids[t], NULL, dict_worker, &args[t]);
        }
        for (int t = 0; t < num_threads; t++) {
            pthread_join(tids[t], NULL);
            guesses_tried += args[t].guesses;
        }

        double elapsed = now_seconds() - start;

        for (int i = 0; i < count; i++) free(words[i]);
        free(words);
        free(tids);
        free(args);

        snprintf(param_desc, sizeof(param_desc), "dict:%s:threads=%d", argv[4], num_threads);

        printf("\n=== Result ===\n");
        if (g_found_flag) printf("FOUND: \"%s\"\n", g_found_plaintext);
        else printf("Not found in wordlist.\n");
        printf("Threads used:    %d\n", num_threads);
        printf("Guesses tried:   %lld\n", guesses_tried);
        printf("Elapsed time:    %.4f sec\n", elapsed);
        printf("Hashes/second:   %.2f\n", (elapsed > 0) ? (double)guesses_tried / elapsed : 0.0);

        log_result("dict-pthreads", argv[1], param_desc, guesses_tried, elapsed, g_found_flag, g_found_plaintext);
        printf("\nLogged to results.csv\n");

    } else if (strcmp(mode, "brute") == 0) {
        if (argc < 7) { printf("brute mode needs: min_len max_len charset\n"); return 1; }
        if (argc >= 8) {
            int t = atoi(argv[7]);
            if (t > 0) num_threads = t;
        }

        int min_len = atoi(argv[4]);
        int max_len = atoi(argv[5]);
        const char *charset = argv[6];
        int charset_len = (int)strlen(charset);

        pthread_t *tids = (pthread_t *)malloc((size_t)num_threads * sizeof(pthread_t));
        BruteArg *args = (BruteArg *)malloc((size_t)num_threads * sizeof(BruteArg));

        double start = now_seconds();

        for (int length = min_len; length <= max_len && !g_found_flag; length++) {
            uint64_t total = ipow((uint64_t)charset_len, length);
            uint64_t chunk = total / (uint64_t)num_threads;
            uint64_t remainder = total % (uint64_t)num_threads;
            uint64_t cursor = 0;

            for (int t = 0; t < num_threads; t++) {
                uint64_t this_chunk = chunk + (((uint64_t)t < remainder) ? 1 : 0);
                args[t].thread_id = t;
                args[t].ht = ht;
                memcpy(args[t].target, target, (size_t)digest_len);
                args[t].digest_len = digest_len;
                args[t].start_idx = cursor;
                args[t].end_idx = cursor + this_chunk;
                args[t].length = length;
                args[t].charset = charset;
                args[t].charset_len = charset_len;
                args[t].guesses = 0;
                cursor += this_chunk;
                pthread_create(&tids[t], NULL, brute_worker, &args[t]);
            }
            for (int t = 0; t < num_threads; t++) {
                pthread_join(tids[t], NULL);
                guesses_tried += args[t].guesses;
            }
        }

        double elapsed = now_seconds() - start;
        free(tids);
        free(args);

        snprintf(param_desc, sizeof(param_desc), "brute:%d-%d:%s:threads=%d", min_len, max_len, charset, num_threads);

        printf("\n=== Result ===\n");
        if (g_found_flag) printf("FOUND: \"%s\"\n", g_found_plaintext);
        else printf("Not found in search space.\n");
        printf("Threads used:    %d\n", num_threads);
        printf("Guesses tried:   %lld\n", guesses_tried);
        printf("Elapsed time:    %.4f sec\n", elapsed);
        printf("Hashes/second:   %.2f\n", (elapsed > 0) ? (double)guesses_tried / elapsed : 0.0);

        log_result("brute-pthreads", argv[1], param_desc, guesses_tried, elapsed, g_found_flag, g_found_plaintext);
        printf("\nLogged to results.csv\n");

    } else {
        printf("Unknown mode: %s (use 'dict' or 'brute')\n", mode);
        return 1;
    }

    return 0;
}
