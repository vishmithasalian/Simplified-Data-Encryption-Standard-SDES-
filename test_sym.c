#include <stdio.h>
#include "include/sdes.h"
int main() {
    uint16_t key = 0b1010000010;
    SubKeys keys = generate_subkeys(key);
    printf("K1=%02X K2=%02X\n", keys.K1, keys.K2);
    for (int i=0;i<256;i++) {
        uint8_t p = (uint8_t)i;
        uint8_t c = sdes_encrypt_byte(p, keys);
        uint8_t d = sdes_decrypt_byte(c, keys);
        if (d != p) {
            printf("Fail at %02X -> %02X -> %02X\n", p, c, d);
            return 1;
        }
    }
    printf("All 256 bytes symmetric\n");
    return 0;
}
