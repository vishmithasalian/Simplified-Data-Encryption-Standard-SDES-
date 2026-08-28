#include "sdes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

// Helper function to check file extension
static const char* get_file_extension(const char *filename) {
    const char *dot = strrchr(filename, '.');
    if (!dot || dot == filename) return "";
    return dot + 1;
}

static int is_image_file(const char *filename) {
    const char *ext = get_file_extension(filename);
    return (strcasecmp(ext, "png") == 0 || 
            strcasecmp(ext, "jpg") == 0 || 
            strcasecmp(ext, "jpeg") == 0);
}

static uint16_t parse_key(const char *keystr) {
    // keystr is a 10-character binary string like "1010000010"
    if (strlen(keystr) != 10) {
        fprintf(stderr, "Key must be exactly 10 binary digits.\n");
        exit(1);
    }
    uint16_t key = 0;
    for (int i = 0; i < 10; i++) {
        if (keystr[i] != '0' && keystr[i] != '1') {
            fprintf(stderr, "Key must contain only 0 and 1.\n");
            exit(1);
        }
        key = (key << 1) | (keystr[i] - '0');
    }
    return key;
}

static void print_usage(const char *prog) {
    printf("SDES Image Encryption Utility (PNG/JPG/PGM Support)\n\n");
    printf("Usage:\n");
    printf("  %s encrypt_file <input> <output> <10-bit-key-binary>\n", prog);
    printf("  %s decrypt_file <input> <output> <10-bit-key-binary>\n", prog);
    printf("  %s avalanche <10-bit-key-binary> [trials]\n", prog);
    printf("  %s genkeys <10-bit-key-binary>\n", prog);
    printf("\nSupported formats: PNG, JPG, JPEG, PGM\n");
    printf("\nExamples:\n");
    printf("  %s encrypt_file vish.png encrypted.png 1010000010\n", prog);
    printf("  %s decrypt_file encrypted.png decrypted.png 1010000010\n", prog);
    printf("  %s encrypt_file photo.jpg encrypted.jpg 1010000010\n", prog);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "encrypt_file") == 0) {
        if (argc < 5) {
            print_usage(argv[0]);
            return 1;
        }
        const char *infile = argv[2];
        const char *outfile = argv[3];
        uint16_t key = parse_key(argv[4]);
        
        printf("Encrypting: %s -> %s\n", infile, outfile);
        
        // Check if input is PNG/JPG or PGM
        if (is_image_file(infile)) {
            int result = encrypt_image_file(infile, outfile, key);
            return (result == 0) ? 0 : 1;
        } else {
            int result = encrypt_pgm_file(infile, outfile, key);
            return (result == 0) ? 0 : 1;
        }
        
    } else if (strcmp(argv[1], "decrypt_file") == 0) {
        if (argc < 5) {
            print_usage(argv[0]);
            return 1;
        }
        const char *infile = argv[2];
        const char *outfile = argv[3];
        uint16_t key = parse_key(argv[4]);
        
        printf("Decrypting: %s -> %s\n", infile, outfile);
        
        // Check if input is PNG/JPG or PGM
        if (is_image_file(infile)) {
            int result = decrypt_image_file(infile, outfile, key);
            return (result == 0) ? 0 : 1;
        } else {
            int result = decrypt_pgm_file(infile, outfile, key);
            return (result == 0) ? 0 : 1;
        }
        
    } else if (strcmp(argv[1], "avalanche") == 0) {
        if (argc < 3) {
            print_usage(argv[0]);
            return 1;
        }
        uint16_t key = parse_key(argv[2]);
        int trials = (argc >= 4) ? atoi(argv[3]) : 1000;
        if (trials <= 0) trials = 1000;
        double avg = avalanche_test(key, trials);
        printf("Avalanche test with key=%s over %d trials:\n", argv[2], trials);
        printf("Average bits changed: %.4f / 8 (%.2f%%)\n", avg, avg * 100.0 / 8.0);
        return 0;
        
    } else if (strcmp(argv[1], "genkeys") == 0) {
        if (argc < 3) {
            print_usage(argv[0]);
            return 1;
        }
        uint16_t key = parse_key(argv[2]);
        SubKeys keys = generate_subkeys(key);
        printf("Master Key (10-bit): %s\n", argv[2]);
        printf("Subkey K1 (8-bit):   ");
        for (int i = 7; i >= 0; i--) {
            printf("%d", (keys.K1 >> i) & 1);
        }
        printf(" (0x%02X)\n", keys.K1);
        printf("Subkey K2 (8-bit):   ");
        for (int i = 7; i >= 0; i--) {
            printf("%d", (keys.K2 >> i) & 1);
        }
        printf(" (0x%02X)\n", keys.K2);
        return 0;
        
    } else {
        fprintf(stderr, "Unknown command: %s\n", argv[1]);
        print_usage(argv[0]);
        return 1;
    }

    return 0;
}