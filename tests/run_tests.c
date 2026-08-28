#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/sdes.h"

int main() {
    // Basic smoke tests for encryption/decryption symmetry on random bytes
    uint16_t key = 0b1010000010;
    SubKeys keys = generate_subkeys(key);
    printf("Generated K1=%02X K2=%02X\n", keys.K1, keys.K2);
    for (int i=0;i<10;i++) {
        uint8_t p = rand() & 0xFF;
        uint8_t c = sdes_encrypt_byte(p, keys);
        uint8_t d = sdes_decrypt_byte(c, keys);
        if (p!=d) {
            printf("Mismatch: plain=%02X dec=%02X\n", p, d);
            return 1;
        }
    }
    printf("Basic symmetry test passed\n");
    return 0;
}
