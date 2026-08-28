#ifndef SDES_H
#define SDES_H

#include <stdint.h>

typedef struct {
    uint8_t K1;
    uint8_t K2;
} SubKeys;

SubKeys generate_subkeys(uint16_t key10);
uint8_t sdes_encrypt_byte(uint8_t plain, SubKeys keys);
uint8_t sdes_decrypt_byte(uint8_t cipher, SubKeys keys);

/* File helpers */
int encrypt_pgm_file(const char *inpath, const char *outpath, uint16_t key10);
int decrypt_pgm_file(const char *inpath, const char *outpath, uint16_t key10);

/* Avalanche */
double avalanche_test(uint16_t key10, int trials);

#endif // SDES_H
