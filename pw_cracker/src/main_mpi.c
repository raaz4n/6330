/*
 * Open MPI MD5/SHA-1 password cracker: brute-force + dictionary modes.
 *
 * Same guessing logic as main.c / main_omp.c / main_pthreads.c (every
 * brute-force guess is addressed by a single index via index_to_guess), but
 * this is distributed-memory parallelism (Chapter 3: Open MPI) instead of
 * shared-memory threading: there is no shared g_found_flag or mutex here,
 * because MPI ranks do not share an address space at all -- each rank is a
 * separate process, possibly on a separate machine.
 *
 * Design: every rank gets the same argv (mpirun passes the full command
 * line to every process) and the same wordlist file on disk, so no
 * scatter/broadcast of the actual work is needed to set things up. Each
 * rank then takes a disjoint, strided slice of the index range (rank,
 * rank+size, rank+2*size, ...) and searches it independently and to
 * completion -- there is no mid-search "someone else already found it,
 * stop" signal, which keeps the communication pattern simple and is a
 * reasonable trade-off for a brute-force search over a bounded space.
 * Once every rank finishes its slice, MPI_Reduce sums the guess counts
 * (SUM reduction) and MPI_Gather collects each rank's {found, plaintext}
 * result at rank 0, which is the only rank that prints and logs.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <mpi.h>
#include "md5.h"
#include "sha1.h"

typedef enum { HASH_MD5, HASH_SHA1 } HashType;

typedef struct {
    int found;
    char plaintext[256];
} RankResult;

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

int main(int argc, char **argv) {
    MPI_Init(&argc, &argv);
    int rank, size;
    MPI_Comm_rank(MPI_COMM_WORLD, &rank);
    MPI_Comm_size(MPI_COMM_WORLD, &size);

    if (argc < 4) {
        if (rank == 0) {
            printf("Usage (run with mpirun -np N):\n");
            printf("  %s <md5|sha1> <target_hash_hex> dict <wordlist_file>\n", argv[0]);
            printf("  %s <md5|sha1> <target_hash_hex> brute <min_len> <max_len> <charset>\n", argv[0]);
            printf("\nNumber of processes is set by mpirun -np, not an argv flag.\n");
        }
        MPI_Finalize();
        return 1;
    }

    HashType ht;
    if (strcmp(argv[1], "md5") == 0) ht = HASH_MD5;
    else if (strcmp(argv[1], "sha1") == 0) ht = HASH_SHA1;
    else {
        if (rank == 0) printf("Unknown hash type: %s (use md5 or sha1)\n", argv[1]);
        MPI_Finalize();
        return 1;
    }

    int digest_len = (ht == HASH_MD5) ? 16 : 20;
    unsigned char target[20];
    if ((int)strlen(argv[2]) != digest_len * 2 || !hex_to_bytes(argv[2], target, digest_len)) {
        if (rank == 0) printf("Target hash must be %d hex characters for %s\n", digest_len * 2, argv[1]);
        MPI_Finalize();
        return 1;
    }

    const char *mode = argv[3];
    int local_found = 0;
    long long local_guesses = 0;
    char local_plaintext[256] = {0};
    char param_desc[256] = {0};

    double t_start = MPI_Wtime();

    if (strcmp(mode, "dict") == 0) {
        if (argc < 5) {
            if (rank == 0) printf("dict mode needs a wordlist file\n");
            MPI_Finalize();
            return 1;
        }

        FILE *wf = fopen(argv[4], "r");
        if (!wf) {
            if (rank == 0) printf("Could not open wordlist: %s\n", argv[4]);
            MPI_Finalize();
            return 1;
        }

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

        unsigned char digest[20];
        for (int i = rank; i < count; i += size) {
            compute_hash(ht, words[i], digest);
            local_guesses++;
            if (hashes_equal(ht, digest, target)) {
                local_found = 1;
                strncpy(local_plaintext, words[i], sizeof(local_plaintext) - 1);
                break;
            }
        }

        for (int i = 0; i < count; i++) free(words[i]);
        free(words);

        snprintf(param_desc, sizeof(param_desc), "dict:%s:ranks=%d", argv[4], size);

    } else if (strcmp(mode, "brute") == 0) {
        if (argc < 7) {
            if (rank == 0) printf("brute mode needs: min_len max_len charset\n");
            MPI_Finalize();
            return 1;
        }

        int min_len = atoi(argv[4]);
        int max_len = atoi(argv[5]);
        const char *charset = argv[6];
        int charset_len = (int)strlen(charset);

        char guess[64];
        unsigned char digest[20];
        int global_stop = 0;

        for (int length = min_len; length <= max_len && !global_stop; length++) {
            uint64_t total = ipow((uint64_t)charset_len, length);

            for (uint64_t idx = (uint64_t)rank; idx < total; idx += (uint64_t)size) {
                index_to_guess(idx, guess, length, charset, charset_len);
                compute_hash(ht, guess, digest);
                local_guesses++;

                if (hashes_equal(ht, digest, target)) {
                    local_found = 1;
                    strncpy(local_plaintext, guess, sizeof(local_plaintext) - 1);
                    break;
                }
            }

            /* Let every rank finish the current length, then have all ranks
               agree on whether to stop before moving to the next length --
               an MPI_Allreduce (logical OR) is the simplest way to turn N
               independent local results into one shared decision. */
            int local_flag = local_found;
            MPI_Allreduce(&local_flag, &global_stop, 1, MPI_INT, MPI_LOR, MPI_COMM_WORLD);
        }

        snprintf(param_desc, sizeof(param_desc), "brute:%d-%d:%s:ranks=%d", min_len, max_len, charset, size);

    } else {
        if (rank == 0) printf("Unknown mode: %s (use 'dict' or 'brute')\n", mode);
        MPI_Finalize();
        return 1;
    }

    double t_elapsed = MPI_Wtime() - t_start;

    long long total_guesses = 0;
    MPI_Reduce(&local_guesses, &total_guesses, 1, MPI_LONG_LONG, MPI_SUM, 0, MPI_COMM_WORLD);

    RankResult my_result;
    my_result.found = local_found;
    memcpy(my_result.plaintext, local_plaintext, sizeof(my_result.plaintext));

    RankResult *all_results = NULL;
    if (rank == 0) all_results = (RankResult *)malloc((size_t)size * sizeof(RankResult));

    MPI_Gather(&my_result, sizeof(RankResult), MPI_BYTE,
               all_results, sizeof(RankResult), MPI_BYTE,
               0, MPI_COMM_WORLD);

    if (rank == 0) {
        int found = 0;
        char plaintext[256] = {0};
        for (int r = 0; r < size; r++) {
            if (all_results[r].found) {
                found = 1;
                strncpy(plaintext, all_results[r].plaintext, sizeof(plaintext) - 1);
                break;
            }
        }
        free(all_results);

        printf("\n=== Result ===\n");
        if (found) printf("FOUND: \"%s\"\n", plaintext);
        else printf("Not found.\n");
        printf("MPI ranks used:  %d\n", size);
        printf("Guesses tried:   %lld\n", total_guesses);
        printf("Elapsed time:    %.4f sec\n", t_elapsed);
        printf("Hashes/second:   %.2f\n", (t_elapsed > 0) ? (double)total_guesses / t_elapsed : 0.0);

        const char *mode_tag = (strcmp(mode, "dict") == 0) ? "dict-mpi" : "brute-mpi";
        log_result(mode_tag, argv[1], param_desc, total_guesses, t_elapsed, found, plaintext);
        printf("\nLogged to results.csv\n");
    }

    MPI_Finalize();
    return 0;
}
