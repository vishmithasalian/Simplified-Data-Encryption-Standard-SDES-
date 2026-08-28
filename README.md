# SDES C Project (Improved)

This project implements Simplified DES (SDES) in C, provides an example command-line tool to:
- encrypt/decrypt P5 (binary) 8-bit PGM images,
- run an avalanche test to measure diffusion,
- generate subkeys for a given 10-bit key.

Build:
```
make
```

Usage examples:
```
./sdes genkeys 1010000010
./sdes encrypt_file input.pgm encrypted.pgm 1010000010
./sdes decrypt_file encrypted.pgm decrypted.pgm 1010000010
./sdes avalanche 1010000010 10000
```

Notes:
- Only binary PGM (P5) with maxval <= 255 is supported.
- The header copying is a simple heuristic; if a PGM has long comments the header copying still works on common files but may need improvements.
