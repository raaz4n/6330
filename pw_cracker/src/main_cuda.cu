/*
 * CUDA GPU-parallel MD5 brute-force cracker.
 *
 * Scope note: MD5 only for now (SHA-1 device port is documented future
 * work). Each GPU thread computes exactly one guess from its global thread
 * index, hashes it, and compares to the target -- the same "one guess per
 * independent unit of work" design as main.c and main_omp.c, just with
 * threads numbering in the thousands instead of a handful of CPU cores.
 *
 * The device-side MD5 below is a single-block specialization: since every
 * password tested here is well under 56 bytes, RFC 1321 padding always
 * produces exactly one 64-byte block, so there's no need for the
 * multi-block streaming logic in the CPU md5.c -- this builds that one
 * block directly. The round constants and shift amounts are copied
 * verbatim from the already self-tested md5.c in this project, so the
 * math itself is the same code, just restructured for the GPU.
 *
 * Naive version: no shared/constant-memory tuning yet. The literature
 * cited in the intro (Hendarto, Ge, Wang) all found that's where the real
 * gains are -- that optimization pass is the documented next step, not
 * done here due to time constraints.
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <ctime>
#include <cuda_runtime.h>

#define MAX_PW_LEN 16

__constant__ char d_charset[128];
__constant__ unsigned char d_target[16];

__device__ int d_found = 0;
__device__ char d_found_plain[MAX_PW_LEN + 1];

#define F(x, y, z) (((x) & (y)) | ((~x) & (z)))
#define G(x, y, z) (((x) & (z)) | ((y) & (~z)))
#define H(x, y, z) ((x) ^ (y) ^ (z))
#define I(x, y, z) ((y) ^ ((x) | (~z)))
#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define FF(a,b,c,d,x,s,ac) { (a)+=F((b),(c),(d))+(x)+(unsigned int)(ac); (a)=ROTL((a),(s)); (a)+=(b); }
#define GG(a,b,c,d,x,s,ac) { (a)+=G((b),(c),(d))+(x)+(unsigned int)(ac); (a)=ROTL((a),(s)); (a)+=(b); }
#define HH(a,b,c,d,x,s,ac) { (a)+=H((b),(c),(d))+(x)+(unsigned int)(ac); (a)=ROTL((a),(s)); (a)+=(b); }
#define II(a,b,c,d,x,s,ac) { (a)+=I((b),(c),(d))+(x)+(unsigned int)(ac); (a)=ROTL((a),(s)); (a)+=(b); }

/* Hashes a short (<56 byte) message in exactly one MD5 block. Mirrors
   MD5_Transform in md5.c -- same constants, same structure, just reading
   straight from registers/local memory instead of a streaming context. */
__device__ __forceinline__ void md5_single_block(const char *msg, int len, unsigned int digest_out[4]) {
    unsigned char block[64];
    for (int i = 0; i < len; i++) block[i] = (unsigned char)msg[i];
    block[len] = 0x80;
    for (int i = len + 1; i < 56; i++) block[i] = 0;
    unsigned long long bitlen = (unsigned long long)len * 8ULL;
    for (int i = 0; i < 8; i++) block[56 + i] = (unsigned char)((bitlen >> (8 * i)) & 0xFF);

    unsigned int x[16];
    for (int i = 0; i < 16; i++) {
        x[i] = ((unsigned int)block[i * 4]) | ((unsigned int)block[i * 4 + 1] << 8) |
               ((unsigned int)block[i * 4 + 2] << 16) | ((unsigned int)block[i * 4 + 3] << 24);
    }

    unsigned int a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;

    FF(a,b,c,d,x[0],7,0xd76aa478);  FF(d,a,b,c,x[1],12,0xe8c7b756);
    FF(c,d,a,b,x[2],17,0x242070db); FF(b,c,d,a,x[3],22,0xc1bdceee);
    FF(a,b,c,d,x[4],7,0xf57c0faf);  FF(d,a,b,c,x[5],12,0x4787c62a);
    FF(c,d,a,b,x[6],17,0xa8304613); FF(b,c,d,a,x[7],22,0xfd469501);
    FF(a,b,c,d,x[8],7,0x698098d8);  FF(d,a,b,c,x[9],12,0x8b44f7af);
    FF(c,d,a,b,x[10],17,0xffff5bb1);FF(b,c,d,a,x[11],22,0x895cd7be);
    FF(a,b,c,d,x[12],7,0x6b901122); FF(d,a,b,c,x[13],12,0xfd987193);
    FF(c,d,a,b,x[14],17,0xa679438e);FF(b,c,d,a,x[15],22,0x49b40821);

    GG(a,b,c,d,x[1],5,0xf61e2562);  GG(d,a,b,c,x[6],9,0xc040b340);
    GG(c,d,a,b,x[11],14,0x265e5a51);GG(b,c,d,a,x[0],20,0xe9b6c7aa);
    GG(a,b,c,d,x[5],5,0xd62f105d);  GG(d,a,b,c,x[10],9,0x02441453);
    GG(c,d,a,b,x[15],14,0xd8a1e681);GG(b,c,d,a,x[4],20,0xe7d3fbc8);
    GG(a,b,c,d,x[9],5,0x21e1cde6);  GG(d,a,b,c,x[14],9,0xc33707d6);
    GG(c,d,a,b,x[3],14,0xf4d50d87); GG(b,c,d,a,x[8],20,0x455a14ed);
    GG(a,b,c,d,x[13],5,0xa9e3e905); GG(d,a,b,c,x[2],9,0xfcefa3f8);
    GG(c,d,a,b,x[7],14,0x676f02d9); GG(b,c,d,a,x[12],20,0x8d2a4c8a);

    HH(a,b,c,d,x[5],4,0xfffa3942);  HH(d,a,b,c,x[8],11,0x8771f681);
    HH(c,d,a,b,x[11],16,0x6d9d6122);HH(b,c,d,a,x[14],23,0xfde5380c);
    HH(a,b,c,d,x[1],4,0xa4beea44);  HH(d,a,b,c,x[4],11,0x4bdecfa9);
    HH(c,d,a,b,x[7],16,0xf6bb4b60); HH(b,c,d,a,x[10],23,0xbebfbc70);
    HH(a,b,c,d,x[13],4,0x289b7ec6); HH(d,a,b,c,x[0],11,0xeaa127fa);
    HH(c,d,a,b,x[3],16,0xd4ef3085); HH(b,c,d,a,x[6],23,0x04881d05);
    HH(a,b,c,d,x[9],4,0xd9d4d039);  HH(d,a,b,c,x[12],11,0xe6db99e5);
    HH(c,d,a,b,x[15],16,0x1fa27cf8);HH(b,c,d,a,x[2],23,0xc4ac5665);

    II(a,b,c,d,x[0],6,0xf4292244);  II(d,a,b,c,x[7],10,0x432aff97);
    II(c,d,a,b,x[14],15,0xab9423a7);II(b,c,d,a,x[5],21,0xfc93a039);
    II(a,b,c,d,x[12],6,0x655b59c3); II(d,a,b,c,x[3],10,0x8f0ccc92);
    II(c,d,a,b,x[10],15,0xffeff47d);II(b,c,d,a,x[1],21,0x85845dd1);
    II(a,b,c,d,x[8],6,0x6fa87e4f);  II(d,a,b,c,x[15],10,0xfe2ce6e0);
    II(c,d,a,b,x[6],15,0xa3014314); II(b,c,d,a,x[13],21,0x4e0811a1);
    II(a,b,c,d,x[4],6,0xf7537e82);  II(d,a,b,c,x[11],10,0xbd3af235);
    II(c,d,a,b,x[2],15,0x2ad7d2bb); II(b,c,d,a,x[9],21,0xeb86d391);

    digest_out[0] = a + 0x67452301;
    digest_out[1] = b + 0xefcdab89;
    digest_out[2] = c + 0x98badcfe;
    digest_out[3] = d + 0x10325476;
}

/* index -> guess string, identical base-N counting scheme as the CPU
   versions (index_to_guess in main.c / main_omp.c) -- same math, device side. */
__device__ __forceinline__ void device_index_to_guess(unsigned long long index, char *out, int length, int charset_len) {
    for (int pos = length - 1; pos >= 0; pos--) {
        out[pos] = d_charset[index % (unsigned long long)charset_len];
        index /= (unsigned long long)charset_len;
    }
    out[length] = '\0';
}

__global__ void crack_kernel(unsigned long long offset, unsigned long long count, int length, int charset_len) {
    unsigned long long tid = (unsigned long long)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= count) return;
    if (d_found) return;

    unsigned long long idx = offset + tid;

    char guess[MAX_PW_LEN + 1];
    device_index_to_guess(idx, guess, length, charset_len);

    unsigned int digest[4];
    md5_single_block(guess, length, digest);

    /* Compare digest (4 little-endian uint32 words) against the 16-byte target. */
    unsigned char bytes[16];
    for (int i = 0; i < 4; i++) {
        bytes[i * 4 + 0] = (unsigned char)(digest[i] & 0xFF);
        bytes[i * 4 + 1] = (unsigned char)((digest[i] >> 8) & 0xFF);
        bytes[i * 4 + 2] = (unsigned char)((digest[i] >> 16) & 0xFF);
        bytes[i * 4 + 3] = (unsigned char)((digest[i] >> 24) & 0xFF);
    }

    bool match = true;
    for (int i = 0; i < 16; i++) {
        if (bytes[i] != d_target[i]) { match = false; break; }
    }

    if (match) {
        if (atomicExch(&d_found, 1) == 0) {
            for (int i = 0; i <= length; i++) d_found_plain[i] = guess[i];
        }
    }
}

static int hex_to_bytes(const char *hex, unsigned char *out, int out_len) {
    for (int i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return 0;
        out[i] = (unsigned char)byte;
    }
    return 1;
}

static unsigned long long ipow(unsigned long long base, int exp) {
    unsigned long long result = 1;
    for (int i = 0; i < exp; i++) result *= base;
    return result;
}

static double now_seconds(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void log_result(const char *mode, const char *param, unsigned long long guesses,
                        double elapsed, int found, const char *plaintext) {
    FILE *f = fopen("results.csv", "a");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    if (size == 0) fprintf(f, "mode,hashtype,param,guesses_tried,elapsed_sec,hashes_per_sec,found,plaintext\n");
    double hps = (elapsed > 0) ? (double)guesses / elapsed : 0.0;
    fprintf(f, "%s,md5,%s,%llu,%.6f,%.2f,%d,%s\n",
            mode, param, guesses, elapsed, hps, found, found ? plaintext : "");
    fclose(f);
}

#define CUDA_CHECK(call) do { \
    cudaError_t err = (call); \
    if (err != cudaSuccess) { \
        fprintf(stderr, "CUDA error at %s:%d: %s\n", __FILE__, __LINE__, cudaGetErrorString(err)); \
        exit(1); \
    } \
} while (0)

int main(int argc, char **argv) {
    if (argc < 5) {
        printf("Usage: %s <target_hash_hex_md5> <min_len> <max_len> <charset> [chunk_pow2]\n", argv[0]);
        printf("Example:\n");
        printf("  %s 68f0b27b5d8595d5d950d650c27bd072 1 6 abcdefghijklmnopqrstuvwxyz0123456789\n", argv[0]);
        printf("\n[chunk_pow2] controls guesses per kernel launch (default 24 -> 2^24 ~ 16.7M).\n");
        return 1;
    }

    unsigned char target[16];
    if (strlen(argv[1]) != 32 || !hex_to_bytes(argv[1], target, 16)) {
        printf("Target hash must be 32 hex characters (MD5)\n");
        return 1;
    }

    int min_len = atoi(argv[2]);
    int max_len = atoi(argv[3]);
    const char *charset = argv[4];
    int charset_len = (int)strlen(charset);
    int chunk_pow2 = (argc >= 6) ? atoi(argv[5]) : 24;
    unsigned long long chunk_size = 1ULL << chunk_pow2;

    if (max_len > MAX_PW_LEN) { printf("max_len capped at %d\n", MAX_PW_LEN); return 1; }

    CUDA_CHECK(cudaMemcpyToSymbol(d_charset, charset, (size_t)(charset_len + 1)));
    CUDA_CHECK(cudaMemcpyToSymbol(d_target, target, 16));

    int zero = 0;
    CUDA_CHECK(cudaMemcpyToSymbol(d_found, &zero, sizeof(int)));

    int threads_per_block = 256;
    unsigned long long guesses_tried = 0;
    int found = 0;
    char found_plain[MAX_PW_LEN + 1] = {0};

    double start = now_seconds();

    for (int length = min_len; length <= max_len && !found; length++) {
        unsigned long long total = ipow((unsigned long long)charset_len, length);

        for (unsigned long long offset = 0; offset < total; offset += chunk_size) {
            unsigned long long this_chunk = (total - offset < chunk_size) ? (total - offset) : chunk_size;
            unsigned long long blocks = (this_chunk + threads_per_block - 1) / threads_per_block;

            crack_kernel<<<(unsigned int)blocks, threads_per_block>>>(offset, this_chunk, length, charset_len);
            CUDA_CHECK(cudaGetLastError());
            CUDA_CHECK(cudaDeviceSynchronize());

            guesses_tried += this_chunk;

            CUDA_CHECK(cudaMemcpyFromSymbol(&found, d_found, sizeof(int)));
            if (found) {
                CUDA_CHECK(cudaMemcpyFromSymbol(found_plain, d_found_plain, sizeof(found_plain)));
                break;
            }
        }
    }

    double elapsed = now_seconds() - start;
    double hps = (elapsed > 0) ? (double)guesses_tried / elapsed : 0.0;

    printf("\n=== Result ===\n");
    if (found) printf("FOUND: \"%s\"\n", found_plain);
    else printf("Not found in search space.\n");
    printf("Guesses tried:   %llu\n", guesses_tried);
    printf("Elapsed time:    %.4f sec\n", elapsed);
    printf("Hashes/second:   %.2f\n", hps);

    char param_desc[256];
    snprintf(param_desc, sizeof(param_desc), "brute:%d-%d:%s:cuda:threads_per_block=%d", min_len, max_len, charset, threads_per_block);
    log_result("brute-cuda", param_desc, guesses_tried, elapsed, found, found_plain);
    printf("\nLogged to results.csv\n");

    return 0;
}
