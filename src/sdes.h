#ifndef SDES_H
#define SDES_H

#include <stdint.h>

typedef struct {
    uint8_t K1;
    uint8_t K2;
} SubKeys;

// Key generation
SubKeys generate_subkeys(uint16_t key10);

// Core encryption/decryption
uint8_t sdes_encrypt_byte(uint8_t plain, SubKeys keys);
uint8_t sdes_decrypt_byte(uint8_t cipher, SubKeys keys);

// PGM file operations (original)
int encrypt_pgm_file(const char *inpath, const char *outpath, uint16_t key10);
int decrypt_pgm_file(const char *inpath, const char *outpath, uint16_t key10);

// ADD THESE TWO NEW FUNCTION DECLARATIONS
int encrypt_image_file(const char *inpath, const char *outpath, uint16_t key10);
int decrypt_image_file(const char *inpath, const char *outpath, uint16_t key10);

// Avalanche effect test
double avalanche_test(uint16_t key10, int trials);

#endif // SDES_H