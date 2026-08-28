#include "sdes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

// ADD THESE TWO LINES AT THE TOP (after your includes)
#define STB_IMAGE_IMPLEMENTATION
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "stb_image.h"
#include "stb_image_write.h"

/* Permutation helpers: arrays are 1-based indices */
static int get_bit(uint8_t x, int pos) { return (x >> pos) & 1; }
/* get bit of 4-bit or 8-bit types using 0-based from right */
static uint8_t set_bit(uint8_t x, int pos, int v) {
    if (v) x |= (1 << pos); else x &= ~(1 << pos);
    return x;
}

/* Permutation tables (1-based positions from left/MSB for the described SDES) */
/* We'll work with arrays adapted for 8-bit/10-bit operations using 0-based LSB */
/* To simplify, implement permutations by treating positions from MSB (left) as pos 9..0 */

static const int P10[10] = {3,5,2,7,4,10,1,9,8,6};
static const int P8[8]  = {6,3,7,4,8,5,10,9};
static const int IP[8]  = {2,6,3,1,4,8,5,7};
static const int IP_INV[8] = {4,1,3,5,7,2,8,6};
static const int EP[8] = {4,1,2,3,2,3,4,1};
static const int P4[4] = {2,4,3,1};

static const int S0[4][4] = {
    {1,0,3,2},
    {3,2,1,0},
    {0,2,1,3},
    {3,1,3,2}
};

static const int S1[4][4] = {
    {0,1,2,3},
    {2,0,1,3},
    {3,0,1,0},
    {2,1,0,3}
};

/* Helpers to permute a bit-string represented as integer of 'len' bits.
   positions[] contains 1-based positions (left=1) mapping to output order. */
static uint16_t permute_bits_uint16(uint16_t in, const int *positions, int out_len, int in_len) {
    uint16_t out = 0;
    for (int i = 0; i < out_len; ++i) {
        int pos_from_left = positions[i]; // 1-based
        int pos_from_right = in_len - pos_from_left; // 0-based from LSB
        int bit = (in >> pos_from_right) & 1;
        out = (out << 1) | bit;
    }
    return out;
}

/* left shift for n-bit halves stored in low bits */
static uint16_t left_shift(uint16_t half, int half_len, int shifts) {
    int mask = (1<<half_len)-1;
    half &= mask;
    return ((half << shifts) & mask) | ((half >> (half_len - shifts)) & mask);
}

SubKeys generate_subkeys(uint16_t key10) {
    // key10 should be 10-bit value (0..1023). Use P10 then splits.
    uint16_t p10 = permute_bits_uint16(key10, P10, 10, 10);
    int left5 = (p10 >> 5) & 0x1F;
    int right5 = p10 & 0x1F;
    left5 = left_shift(left5,5,1);
    right5 = left_shift(right5,5,1);
    uint16_t combined = (left5 << 5) | right5;
    uint8_t K1 = permute_bits_uint16(combined, P8, 8, 10) & 0xFF;

    // second shift (2 more)
    left5 = left_shift(left5,5,2);
    right5 = left_shift(right5,5,2);
    combined = (left5 << 5) | right5;
    uint8_t K2 = permute_bits_uint16(combined, P8, 8, 10) & 0xFF;

    SubKeys keys = {K1, K2};
    return keys;
}

/* function F: expand, xor with subkey, S-boxes, P4 */
static uint8_t functionF(uint8_t right4, uint8_t subkey8) {
    // expand right4 (4 bits) using EP -> 8 bits
    uint8_t expanded = permute_bits_uint16(right4, EP, 8, 4);
    uint8_t x = expanded ^ subkey8;

    // split to two 4-bit halves
    uint8_t left4 = (x >> 4) & 0xF;
    uint8_t right4b = x & 0xF;

    // S-box S0 (left4) and S1 (right4b)
    int row = ((left4 & 0x8) >> 2) | (left4 & 0x1); // bits b1 b4 -> row
    int col = (left4 >> 1) & 0x3;
    int s0 = S0[row][col];

    row = ((right4b & 0x8) >> 2) | (right4b & 0x1);
    col = (right4b >> 1) & 0x3;
    int s1 = S1[row][col];

    uint8_t sbox_out = (s0 << 2) | s1; // 4 bits
    uint8_t p4 = permute_bits_uint16(sbox_out, P4, 4, 4) & 0xF;
    return p4;
}

uint8_t sdes_encrypt_byte(uint8_t plain, SubKeys keys) {
    // initial permutation IP (8 bits)
    uint8_t ip = permute_bits_uint16(plain, IP, 8, 8) & 0xFF;

    uint8_t left = (ip >> 4) & 0xF;
    uint8_t right = ip & 0xF;

    uint8_t f1 = functionF(right, keys.K1);
    uint8_t new_left = left ^ f1;

    // swap
    uint8_t tmp = right;
    right = new_left;
    left = tmp;

    uint8_t f2 = functionF(right, keys.K2);
    left = left ^ f2;

    uint8_t preoutput = (left << 4) | right;
    uint8_t cipher = permute_bits_uint16(preoutput, IP_INV, 8, 8) & 0xFF;
    return cipher;
}

uint8_t sdes_decrypt_byte(uint8_t cipher, SubKeys keys) {
    // same but K2 then K1
    uint8_t ip = permute_bits_uint16(cipher, IP, 8, 8) & 0xFF;
    uint8_t left = (ip >> 4) & 0xF;
    uint8_t right = ip & 0xF;

    uint8_t f1 = functionF(right, keys.K2);
    uint8_t new_left = left ^ f1;

    // swap
    uint8_t tmp = right;
    right = new_left;
    left = tmp;

    uint8_t f2 = functionF(right, keys.K1);
    left = left ^ f2;

    uint8_t preoutput = (left << 4) | right;
    uint8_t plain = permute_bits_uint16(preoutput, IP_INV, 8, 8) & 0xFF;
    return plain;
}

/* PGM helpers: only support P5 8-bit grayscale PGM */

static int read_pgm_header(FILE *f, int *width, int *height, int *maxval) {
    // Read magic number (should be P5)
    char magic[3] = {0};
    if (fscanf(f, " %2s", magic) != 1) return -1;
    if (strcmp(magic, "P5") != 0) return -2;

    // Read width, height, and maxval — skip comments starting with '#'
    int w = 0, h = 0, m = 0;
    int items = 0;
    while (items < 3) {
        int c = fgetc(f);
        if (c == EOF) return -1;
        if (c == '#') {
            // skip comment line
            while ((c = fgetc(f)) != EOF && c != '\n');
            continue;
        }
        if (isspace(c)) continue;
        ungetc(c, f);
        if (items == 0) {
            if (fscanf(f, "%d", &w) != 1) return -1;
        } else if (items == 1) {
            if (fscanf(f, "%d", &h) != 1) return -1;
        } else if (items == 2) {
            if (fscanf(f, "%d", &m) != 1) return -1;
        }
        items++;
    }

    // Consume single whitespace (newline) after maxval
    int c = fgetc(f);
    if (c == '\r') c = fgetc(f);
    if (c != '\n' && !isspace(c)) ungetc(c, f);

    *width = w;
    *height = h;
    *maxval = m;
    return 0;
}

// ADD THIS NEW HELPER FUNCTION - Get file extension
static const char* get_file_extension(const char *filename) {
    const char *dot = strrchr(filename, '.');
    if (!dot || dot == filename) return "";
    return dot + 1;
}

// ADD THIS NEW HELPER FUNCTION - Check if file is PNG/JPG
static int is_image_file(const char *filename) {
    const char *ext = get_file_extension(filename);
    return (strcasecmp(ext, "png") == 0 || 
            strcasecmp(ext, "jpg") == 0 || 
            strcasecmp(ext, "jpeg") == 0);
}

// ADD THIS NEW FUNCTION - Encrypt PNG/JPG files
int encrypt_image_file(const char *inpath, const char *outpath, uint16_t key10) {
    int width, height, channels;
    unsigned char *img_data = stbi_load(inpath, &width, &height, &channels, 0);
    
    if (!img_data) {
        fprintf(stderr, "Error: Could not load image file: %s\n", inpath);
        fprintf(stderr, "STB Error: %s\n", stbi_failure_reason());
        return -1;
    }
    
    printf("Loaded image: %dx%d, %d channels\n", width, height, channels);
    
    // Generate keys
    SubKeys keys = generate_subkeys(key10);
    
    // Encrypt each byte
    size_t total_bytes = (size_t)width * height * channels;
    for (size_t i = 0; i < total_bytes; i++) {
        img_data[i] = sdes_encrypt_byte(img_data[i], keys);
    }
    
    // Determine output format and save
    const char *out_ext = get_file_extension(outpath);
    int write_result = 0;
    
    if (strcasecmp(out_ext, "png") == 0) {
        write_result = stbi_write_png(outpath, width, height, channels, 
                                     img_data, width * channels);
    } else if (strcasecmp(out_ext, "jpg") == 0 || strcasecmp(out_ext, "jpeg") == 0) {
        write_result = stbi_write_jpg(outpath, width, height, channels, 
                                     img_data, 90);
    } else {
        // Default to PNG if unknown extension
        write_result = stbi_write_png(outpath, width, height, channels, 
                                     img_data, width * channels);
    }
    
    stbi_image_free(img_data);
    
    if (!write_result) {
        fprintf(stderr, "Error: Could not write output file: %s\n", outpath);
        return -1;
    }
    
    printf("Successfully encrypted: %s -> %s\n", inpath, outpath);
    return 0;
}

// ADD THIS NEW FUNCTION - Decrypt PNG/JPG files
int decrypt_image_file(const char *inpath, const char *outpath, uint16_t key10) {
    int width, height, channels;
    unsigned char *img_data = stbi_load(inpath, &width, &height, &channels, 0);
    
    if (!img_data) {
        fprintf(stderr, "Error: Could not load image file: %s\n", inpath);
        fprintf(stderr, "STB Error: %s\n", stbi_failure_reason());
        return -1;
    }
    
    printf("Loaded image: %dx%d, %d channels\n", width, height, channels);
    
    // Generate keys
    SubKeys keys = generate_subkeys(key10);
    
    // Decrypt each byte
    size_t total_bytes = (size_t)width * height * channels;
    for (size_t i = 0; i < total_bytes; i++) {
        img_data[i] = sdes_decrypt_byte(img_data[i], keys);
    }
    
    // Determine output format and save
    const char *out_ext = get_file_extension(outpath);
    int write_result = 0;
    
    if (strcasecmp(out_ext, "png") == 0) {
        write_result = stbi_write_png(outpath, width, height, channels, 
                                     img_data, width * channels);
    } else if (strcasecmp(out_ext, "jpg") == 0 || strcasecmp(out_ext, "jpeg") == 0) {
        write_result = stbi_write_jpg(outpath, width, height, channels, 
                                     img_data, 90);
    } else {
        // Default to PNG if unknown extension
        write_result = stbi_write_png(outpath, width, height, channels, 
                                     img_data, width * channels);
    }
    
    stbi_image_free(img_data);
    
    if (!write_result) {
        fprintf(stderr, "Error: Could not write output file: %s\n", outpath);
        return -1;
    }
    
    printf("Successfully decrypted: %s -> %s\n", inpath, outpath);
    return 0;
}

int encrypt_pgm_file(const char *inpath, const char *outpath, uint16_t key10) {
    FILE *fin = fopen(inpath, "rb");
    if (!fin) { perror("open input"); return -1; }
    FILE *fout = fopen(outpath, "wb");
    if (!fout) { perror("open output"); fclose(fin); return -1; }

    int width, height, maxval;
    int r = read_pgm_header(fin, &width, &height, &maxval);
    if (r!=0) { fprintf(stderr, "Unsupported PGM or read error (%d)\n", r); fclose(fin); fclose(fout); return -1; }
    if (maxval>255) { fprintf(stderr, "Only 8-bit PGM supported\n"); fclose(fin); fclose(fout); return -1; }

    // write a simple standard header for output PGM and continue reading pixels from current file position
    fprintf(fout, "P5\n%d %d\n%d\n", width, height, maxval);
    // Now process pixel bytes
    SubKeys keys = generate_subkeys(key10);
    size_t total = (size_t)width * (size_t)height;
    for (size_t i=0;i<total;i++) {
        int b = fgetc(fin);
        if (b==EOF) break;
        uint8_t outb = sdes_encrypt_byte((uint8_t)b, keys);
        fputc(outb, fout);
    }

    fclose(fin); fclose(fout);
    return 0;
}

int decrypt_pgm_file(const char *inpath, const char *outpath, uint16_t key10) {
    // identical to encrypt (SDES is symmetric with subkeys swapped in decrypt)
    FILE *fin = fopen(inpath, "rb");
    if (!fin) { perror("open input"); return -1; }
    FILE *fout = fopen(outpath, "wb");
    if (!fout) { perror("open output"); fclose(fin); return -1; }

    int width, height, maxval;
    int r = read_pgm_header(fin, &width, &height, &maxval);
    if (r!=0) { fprintf(stderr, "Unsupported PGM or read error (%d)\n", r); fclose(fin); fclose(fout); return -1; }
    if (maxval>255) { fprintf(stderr, "Only 8-bit PGM supported\n"); fclose(fin); fclose(fout); return -1; }

    // write standard header for output PGM
    fprintf(fout, "P5\n%d %d\n%d\n", width, height, maxval);

    SubKeys keys = generate_subkeys(key10);
    size_t total = (size_t)width * (size_t)height;
    for (size_t i=0;i<total;i++) {
        int b = fgetc(fin);
        if (b==EOF) break;
        uint8_t outb = sdes_decrypt_byte((uint8_t)b, keys);
        fputc(outb, fout);
    }

    fclose(fin); fclose(fout);
    return 0;
}

/* Avalanche test: flip single plaintext bit and measure differing ciphertext bits */
double avalanche_test(uint16_t key10, int trials) {
    if (trials <= 0) trials = 1000;
    SubKeys keys = generate_subkeys(key10);
    srand((unsigned)time(NULL));
    long total_changed = 0;
    for (int t=0;t<trials;t++) {
        uint8_t plain = rand() & 0xFF;
        int bit_to_flip = rand() % 8;
        uint8_t plain2 = plain ^ (1 << bit_to_flip);
        uint8_t c1 = sdes_encrypt_byte(plain, keys);
        uint8_t c2 = sdes_encrypt_byte(plain2, keys);
        uint8_t diff = c1 ^ c2;
        int changed = 0;
        for (int b=0;b<8;b++) if ((diff >> b) & 1) changed++;
        total_changed += changed;
    }
    return (double)total_changed / (double)trials;
}