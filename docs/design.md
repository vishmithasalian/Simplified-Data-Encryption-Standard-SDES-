# Design Documentation for SDES Implementation

## Overview
The Simplified Data Encryption Standard (SDES) is a symmetric key block cipher that operates on 8-bit blocks of data using a 10-bit key. This document outlines the design decisions and architecture of the SDES implementation in C.

## Architecture
The SDES implementation is structured into several components, each responsible for a specific part of the algorithm:

1. **Key Generation**: 
   - The key generation process takes a 10-bit key and produces two 8-bit subkeys used in the encryption and decryption processes.
   - The key is permuted and split into two halves, which are then shifted and combined to form the subkeys.

2. **Encryption**:
   - The encryption function takes an 8-bit plaintext block and the two generated subkeys.
   - It applies a series of permutations and substitutions (using S-boxes) to transform the plaintext into ciphertext.

3. **Decryption**:
   - The decryption process is similar to encryption but uses the subkeys in reverse order.
   - It ensures that the original plaintext can be recovered from the ciphertext.

4. **Utility Functions**:
   - Utility functions handle bit manipulation tasks, such as permutations and shifts, which are essential for the key generation and encryption/decryption processes.

## Design Decisions
- **Modularity**: The implementation is divided into multiple source files (`sdes.c`, `utils.c`, `examples.c`) to enhance readability and maintainability.
- **Testing**: A separate testing module (`run_tests.c`) is included to validate the correctness of the SDES implementation using predefined test vectors.
- **Documentation**: Comprehensive documentation is provided in the `README.md` and this design document to facilitate understanding and usage of the SDES algorithm.

## Future Enhancements
- Consider implementing additional features such as:
  - Support for variable-length keys.
  - Integration with other encryption standards for comparative analysis.
  - User interface for easier interaction with the encryption and decryption processes.

This design document serves as a foundation for understanding the SDES implementation and can be updated as the project evolves.