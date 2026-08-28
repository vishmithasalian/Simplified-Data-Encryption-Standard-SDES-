#include <stdio.h>
#include "sdes.h"

int main() {
    // Example plaintext and key
    unsigned char plaintext[8] = {0x01, 0x02, 0x03, 0x04};
    unsigned char key[10] = {0x1, 0x0, 0x1, 0x0, 0x1, 0x0, 0x1, 0x0, 0x1, 0x0};

    // Encrypt the plaintext
    unsigned char ciphertext[8];
    encrypt(plaintext, key, ciphertext);

    // Print the ciphertext
    printf("Ciphertext: ");
    for (int i = 0; i < 8; i++) {
        printf("%02X ", ciphertext[i]);
    }
    printf("\n");

    // Decrypt the ciphertext
    unsigned char decrypted[8];
    decrypt(ciphertext, key, decrypted);

    // Print the decrypted text
    printf("Decrypted: ");
    for (int i = 0; i < 8; i++) {
        printf("%02X ", decrypted[i]);
    }
    printf("\n");

    return 0;
}