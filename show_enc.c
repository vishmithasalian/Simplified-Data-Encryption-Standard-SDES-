#include <stdio.h>
#include "include/sdes.h"
int main() {
    uint16_t key = 0b1010000010;
    SubKeys keys = generate_subkeys(key);
    printf("K1=%02X K2=%02X\n", keys.K1, keys.K2);
    int vals[2] = {0,255};
    for (int i=0;i<2;i++) {
        int v = vals[i];
        uint8_t c = sdes_encrypt_byte((uint8_t)v, keys);
        uint8_t d = sdes_decrypt_byte(c, keys);
        printf("%d -> enc=%02X dec=%02X\n", v, c, d);
    }
    return 0;
}
