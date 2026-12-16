/*
AES-GCM, loaded by aes.py. Rebuild the library after changing this file, from the crypto folder:
    macOS:    clang -O2 -shared -fPIC -o aes_algorithm.so aes_algorithm.c
    Linux:    gcc -O2 -shared -fPIC -o aes_algorithm.so aes_algorithm.c
    Windows:  gcc -O2 -shared -o aes_algorithm.dll aes_algorithm.c        (MinGW-w64)
              cl /O2 /LD aes_algorithm.c /Fe:aes_algorithm.dll           (Visual Studio)
-O2 matters: without it everything runs about 5 times slower.
*/
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <inttypes.h>

#define BLOCK_SIZE 16

/* Windows DLLs only make visible what's marked for export (Visual Studio needs this; MinGW exports everything anyway) */
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

unsigned char sbox[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
};

unsigned char mul2[256] = {
    0x00, 0x02, 0x04, 0x06, 0x08, 0x0a, 0x0c, 0x0e, 0x10, 0x12, 0x14, 0x16, 0x18, 0x1a, 0x1c, 0x1e,
    0x20, 0x22, 0x24, 0x26, 0x28, 0x2a, 0x2c, 0x2e, 0x30, 0x32, 0x34, 0x36, 0x38, 0x3a, 0x3c, 0x3e,
    0x40, 0x42, 0x44, 0x46, 0x48, 0x4a, 0x4c, 0x4e, 0x50, 0x52, 0x54, 0x56, 0x58, 0x5a, 0x5c, 0x5e,
    0x60, 0x62, 0x64, 0x66, 0x68, 0x6a, 0x6c, 0x6e, 0x70, 0x72, 0x74, 0x76, 0x78, 0x7a, 0x7c, 0x7e,
    0x80, 0x82, 0x84, 0x86, 0x88, 0x8a, 0x8c, 0x8e, 0x90, 0x92, 0x94, 0x96, 0x98, 0x9a, 0x9c, 0x9e,
    0xa0, 0xa2, 0xa4, 0xa6, 0xa8, 0xaa, 0xac, 0xae, 0xb0, 0xb2, 0xb4, 0xb6, 0xb8, 0xba, 0xbc, 0xbe,
    0xc0, 0xc2, 0xc4, 0xc6, 0xc8, 0xca, 0xcc, 0xce, 0xd0, 0xd2, 0xd4, 0xd6, 0xd8, 0xda, 0xdc, 0xde,
    0xe0, 0xe2, 0xe4, 0xe6, 0xe8, 0xea, 0xec, 0xee, 0xf0, 0xf2, 0xf4, 0xf6, 0xf8, 0xfa, 0xfc, 0xfe,
    0x1b, 0x19, 0x1f, 0x1d, 0x13, 0x11, 0x17, 0x15, 0x0b, 0x09, 0x0f, 0x0d, 0x03, 0x01, 0x07, 0x05,
    0x3b, 0x39, 0x3f, 0x3d, 0x33, 0x31, 0x37, 0x35, 0x2b, 0x29, 0x2f, 0x2d, 0x23, 0x21, 0x27, 0x25,
    0x5b, 0x59, 0x5f, 0x5d, 0x53, 0x51, 0x57, 0x55, 0x4b, 0x49, 0x4f, 0x4d, 0x43, 0x41, 0x47, 0x45,
    0x7b, 0x79, 0x7f, 0x7d, 0x73, 0x71, 0x77, 0x75, 0x6b, 0x69, 0x6f, 0x6d, 0x63, 0x61, 0x67, 0x65,
    0x9b, 0x99, 0x9f, 0x9d, 0x93, 0x91, 0x97, 0x95, 0x8b, 0x89, 0x8f, 0x8d, 0x83, 0x81, 0x87, 0x85,
    0xbb, 0xb9, 0xbf, 0xbd, 0xb3, 0xb1, 0xb7, 0xb5, 0xab, 0xa9, 0xaf, 0xad, 0xa3, 0xa1, 0xa7, 0xa5,
    0xdb, 0xd9, 0xdf, 0xdd, 0xd3, 0xd1, 0xd7, 0xd5, 0xcb, 0xc9, 0xcf, 0xcd, 0xc3, 0xc1, 0xc7, 0xc5,
    0xfb, 0xf9, 0xff, 0xfd, 0xf3, 0xf1, 0xf7, 0xf5, 0xeb, 0xe9, 0xef, 0xed, 0xe3, 0xe1, 0xe7, 0xe5
};

unsigned char mul3[256] = {
    0x00, 0x03, 0x06, 0x05, 0x0c, 0x0f, 0x0a, 0x09, 0x18, 0x1b, 0x1e, 0x1d, 0x14, 0x17, 0x12, 0x11,
    0x30, 0x33, 0x36, 0x35, 0x3c, 0x3f, 0x3a, 0x39, 0x28, 0x2b, 0x2e, 0x2d, 0x24, 0x27, 0x22, 0x21,
    0x60, 0x63, 0x66, 0x65, 0x6c, 0x6f, 0x6a, 0x69, 0x78, 0x7b, 0x7e, 0x7d, 0x74, 0x77, 0x72, 0x71,
    0x50, 0x53, 0x56, 0x55, 0x5c, 0x5f, 0x5a, 0x59, 0x48, 0x4b, 0x4e, 0x4d, 0x44, 0x47, 0x42, 0x41,
    0xc0, 0xc3, 0xc6, 0xc5, 0xcc, 0xcf, 0xca, 0xc9, 0xd8, 0xdb, 0xde, 0xdd, 0xd4, 0xd7, 0xd2, 0xd1,
    0xf0, 0xf3, 0xf6, 0xf5, 0xfc, 0xff, 0xfa, 0xf9, 0xe8, 0xeb, 0xee, 0xed, 0xe4, 0xe7, 0xe2, 0xe1,
    0xa0, 0xa3, 0xa6, 0xa5, 0xac, 0xaf, 0xaa, 0xa9, 0xb8, 0xbb, 0xbe, 0xbd, 0xb4, 0xb7, 0xb2, 0xb1,
    0x90, 0x93, 0x96, 0x95, 0x9c, 0x9f, 0x9a, 0x99, 0x88, 0x8b, 0x8e, 0x8d, 0x84, 0x87, 0x82, 0x81,
    0x9b, 0x98, 0x9d, 0x9e, 0x97, 0x94, 0x91, 0x92, 0x83, 0x80, 0x85, 0x86, 0x8f, 0x8c, 0x89, 0x8a,
    0xab, 0xa8, 0xad, 0xae, 0xa7, 0xa4, 0xa1, 0xa2, 0xb3, 0xb0, 0xb5, 0xb6, 0xbf, 0xbc, 0xb9, 0xba,
    0xfb, 0xf8, 0xfd, 0xfe, 0xf7, 0xf4, 0xf1, 0xf2, 0xe3, 0xe0, 0xe5, 0xe6, 0xef, 0xec, 0xe9, 0xea,
    0xcb, 0xc8, 0xcd, 0xce, 0xc7, 0xc4, 0xc1, 0xc2, 0xd3, 0xd0, 0xd5, 0xd6, 0xdf, 0xdc, 0xd9, 0xda,
    0x5b, 0x58, 0x5d, 0x5e, 0x57, 0x54, 0x51, 0x52, 0x43, 0x40, 0x45, 0x46, 0x4f, 0x4c, 0x49, 0x4a,
    0x6b, 0x68, 0x6d, 0x6e, 0x67, 0x64, 0x61, 0x62, 0x73, 0x70, 0x75, 0x76, 0x7f, 0x7c, 0x79, 0x7a,
    0x3b, 0x38, 0x3d, 0x3e, 0x37, 0x34, 0x31, 0x32, 0x23, 0x20, 0x25, 0x26, 0x2f, 0x2c, 0x29, 0x2a,
    0x0b, 0x08, 0x0d, 0x0e, 0x07, 0x04, 0x01, 0x02, 0x13, 0x10, 0x15, 0x16, 0x1f, 0x1c, 0x19, 0x1a
};

unsigned char Rcon[256] = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
    0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39,
    0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a,
    0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8,
    0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef,
    0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc,
    0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b,
    0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3,
    0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94,
    0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
    0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35,
    0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd, 0x61, 0xc2, 0x9f,
    0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb, 0x8d, 0x01, 0x02, 0x04,
    0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63,
    0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39, 0x72, 0xe4, 0xd3, 0xbd,
    0x61, 0xc2, 0x9f, 0x25, 0x4a, 0x94, 0x33, 0x66, 0xcc, 0x83, 0x1d, 0x3a, 0x74, 0xe8, 0xcb
};


void xorTwoBlocks(unsigned char *outputArray, unsigned char *inputArray1, unsigned char *inputArray2) {
    for (int i = 0; i < BLOCK_SIZE; i++) {
        outputArray[i] = inputArray1[i] ^ inputArray2[i];
    }
}

unsigned char* keyExpansionCore(unsigned char word[4], unsigned char newWord[4], int rconIteration) {
    /*
    The core function of the key expansion:
    Shifts the bytes left, substitutes them, then Rcon's them.
    */
    for (int i = 0; i < 4; i++) {
        newWord[i] = word[(i + 1) % 4];
        newWord[i] = sbox[newWord[i]];
    }
    newWord[0] ^= Rcon[rconIteration];

    return newWord;
}

unsigned char* expandKey(unsigned char* key, int keySize, unsigned char* expandedKey, int expandedKeySize) {
    /*
    Expands the key to a larger size. The key is expanded by adding new bytes
    to the key. The new bytes are generated by applying the S-Box to the last
    byte of the key, and then XORing the result with a Rcon value. The Rcon
    value is a constant that changes every iteration.
   */
    
    // Initialize the expanded key with the original key
    memcpy(expandedKey, key, keySize);

    // Setup variables
    int bytesGenerated = keySize;
    int rconIteration = 1;
    unsigned char word[4];

    while (bytesGenerated < expandedKeySize) {
        // Read the last four generated bytes for the core
        for (int i = 0; i < 4; i++) {
            word[i] = expandedKey[i + bytesGenerated - 4];
        }

        // Perform the core once for each 16 byte key
        if (bytesGenerated % keySize == 0) {

            unsigned char newWord[4];
            keyExpansionCore(word, newWord, rconIteration);
            memcpy(word, newWord, 4);

            rconIteration++;
        }

        // Special case extra step for 256 bit key
        else if (keySize == 32 && bytesGenerated % (keySize / 2) == 0)
        {
            for (int i = 0; i < 4; i++) {
                word[i] = sbox[word[i]];
            }
        }
        
        // Xor the temp word with the four new bytes, 16 bytes back, and store in the expanded key
        for (int i = 0; i < 4; i++) {
            expandedKey[bytesGenerated] = expandedKey[bytesGenerated - keySize] ^ word[i];
            bytesGenerated++;
        }
    }

    return expandedKey;
}


void addRoundKey(unsigned char state[16], unsigned char roundKey[16]) {
    /* Adds a given round key to the state in a Galois Field. It's just XOR. */
    xorTwoBlocks(state, state, roundKey);
}

void subBytes(unsigned char state[16]) {
    /*
    Replace each byte of the state w/ another byte depending on the key
    The subs are taken from the S-Box; a 16x16 grid of 256 byte subs.
    */
    for (int i = 0; i < 16; i++) {
        state[i] = sbox[state[i]];
    }
}

void shiftRows(unsigned char state[16]) {
    /*
    Shifts the rows of the state to the left. The first row is not shifted,
    the second row is shifted by 1 byte to the left. The third row is shifted
    by two bytes, and the final row is shifted by 3 bytes. The bytes wrap around.
    */

    unsigned char tmp[16];
    memcpy(tmp, state, 16);

    state[1] = tmp[5];  // Second row shifted by 1 byte to the left
    state[5] = tmp[9];
    state[9] = tmp[13];
    state[13] = tmp[1];

    state[2] = tmp[10];  // Third row shifted by 2 bytes to the left
    state[6] = tmp[14];
    state[10] = tmp[2];
    state[14] = tmp[6];

    state[3] = tmp[15];  // Fourth row shifted by 3 bytes to the left
    state[7] = tmp[3];
    state[11] = tmp[7];
    state[15] = tmp[11];
}

void mixColumns(unsigned char state[16]) {
    /*
    This is just a matix multiplication of the state and a specific constant array
    Each line is a dot product, and look-up tables are used to skip complicated shit.
    Hard coded is ugly but improves performance significantly over a loop and formula.
    */

    unsigned char tmp[16];

    tmp[0] = mul2[state[0]] ^ mul3[state[1]] ^ state[2] ^ state[3];
    tmp[1] = state[0] ^ mul2[state[1]] ^ mul3[state[2]] ^ state[3];
    tmp[2] = state[0] ^ state[1] ^ mul2[state[2]] ^ mul3[state[3]];
    tmp[3] = mul3[state[0]] ^ state[1] ^ state[2] ^ mul2[state[3]];

    tmp[4] = mul2[state[4]] ^ mul3[state[5]] ^ state[6] ^ state[7];
    tmp[5] = state[4] ^ mul2[state[5]] ^ mul3[state[6]] ^ state[7];
    tmp[6] = state[4] ^ state[5] ^ mul2[state[6]] ^ mul3[state[7]];
    tmp[7] = mul3[state[4]] ^ state[5] ^ state[6] ^ mul2[state[7]];

    tmp[8] = mul2[state[8]] ^ mul3[state[9]] ^ state[10] ^ state[11];
    tmp[9] = state[8] ^ mul2[state[9]] ^ mul3[state[10]] ^ state[11];
    tmp[10] = state[8] ^ state[9] ^ mul2[state[10]] ^ mul3[state[11]];
    tmp[11] = mul3[state[8]] ^ state[9] ^ state[10] ^ mul2[state[11]];

    tmp[12] = mul2[state[12]] ^ mul3[state[13]] ^ state[14] ^ state[15];
    tmp[13] = state[12] ^ mul2[state[13]] ^ mul3[state[14]] ^ state[15];
    tmp[14] = state[12] ^ state[13] ^ mul2[state[14]] ^ mul3[state[15]];
    tmp[15] = mul3[state[12]] ^ state[13] ^ state[14] ^ mul2[state[15]];

    memcpy(state, tmp, 16);
}

void encryptBlock(unsigned char state[16], unsigned char *expandedKey, int noOfRounds) {
    /*
    Encrypts a message using the AES algorithm. The message is encrypted by
    first adding the initial round key, then performing 9 rounds of
    substitution, shifting, mixing, and adding the round key. The final round
    does not include the mix columns step.
    */

    unsigned char roundKey[16];

    memcpy(roundKey, expandedKey, 16); // assign round key
    addRoundKey(state, roundKey); // whitenting

    for (int i = 1; i < noOfRounds; i++) {
        memcpy(roundKey, expandedKey + (i * 16), 16); // assign round key

        subBytes(state);
        shiftRows(state);
        mixColumns(state);
        addRoundKey(state, roundKey);
    }

    // Run final round
    memcpy(roundKey, expandedKey + (noOfRounds * 16), 16); // assign round key
    subBytes(state);
    shiftRows(state);
    addRoundKey(state, roundKey);
}

/*GCM FUNCTIONS*/
unsigned long getNumOfBlocks(unsigned long XLen) {
    return (XLen + BLOCK_SIZE - 1) / BLOCK_SIZE;
}

unsigned long WPA_GET_BE32(const unsigned char *array) {
    return ((unsigned long) array[0] << 24) | ((unsigned long) array[1] << 16) | ((unsigned long) array[2] << 8) | array[3];
}

void WPA_PUT_BE32(unsigned char *array, unsigned long val) {
    array[0] = (val >> 24) & 0xff;
    array[1] = (val >> 16) & 0xff;
    array[2] = (val >> 8) & 0xff;
    array[3] = val & 0xff;
}

unsigned long long WPA_GET_BE64(const unsigned char *array) {
    return ((unsigned long long) WPA_GET_BE32(array) << 32) | WPA_GET_BE32(array + 4);
}

void WPA_PUT_BE64(unsigned char *array, unsigned long long val) {
    WPA_PUT_BE32(array, val >> 32);
    WPA_PUT_BE32(array + 4, val & 0xffffffff);
}

/*  Byte block is incremented by 1. Incrementing Function incs(X)=MSBlen(X)-s(X) || [int(LSBs(X))+1 mod 2s]s Fixed to 32 */
static void inc32(unsigned char *state) {
	unsigned long val;
	val = WPA_GET_BE32(state + BLOCK_SIZE - 4);
	val++;
	WPA_PUT_BE32(state + BLOCK_SIZE - 4, val);
}


static void GCTR (
    unsigned char *Y,
    unsigned char *ICB,
    unsigned char *X,
    unsigned char *expandedKey, 
    unsigned long plaintextLen,
    unsigned int numOfRounds) {

        // Step 1:
        if (plaintextLen == 0) {
            return;
        }

        // Step 2:
        unsigned char tempCB[BLOCK_SIZE] = {0};	// Used to save the last state of CB
        unsigned char CB[BLOCK_SIZE] = {0};

        memcpy(CB, ICB, BLOCK_SIZE);

        // Step 3:
        unsigned long numOfBlocks = getNumOfBlocks(plaintextLen);
        for (unsigned long i = 0; i < numOfBlocks; i++) {

            memcpy(tempCB, CB, BLOCK_SIZE);
            encryptBlock(tempCB, expandedKey, numOfRounds);

            // The last block can be shorter than 16 bytes: only XOR the bytes that are there,
            // so nothing is read or written past the end of X or Y
            unsigned long offset = i * BLOCK_SIZE;
            unsigned long bytesInBlock = plaintextLen - offset < BLOCK_SIZE ? plaintextLen - offset : BLOCK_SIZE;
            for (unsigned long j = 0; j < bytesInBlock; j++) {
                Y[offset + j] = X[offset + j] ^ tempCB[j];
            }

            inc32(CB);
        }
}

/*
Multiplication in GF(2^128) with Shoup's 4-bit tables.

GHASH multiplies every block by the same H, so the work that only depends on H is done once:
table[n] = n * H for every 4-bit value n. Each multiplication then goes through Y 4 bits at a
time (32 steps) instead of 1 bit at a time (128 steps).

A block is held as two 64-bit words: hi is bytes 0-7, lo is bytes 8-15. GCM numbers its bits
backwards (the first bit is x^0), so multiplying by x is a shift to the right, and a bit that
falls off the end is folded back in with R = 11100001 || 0^120.
*/
#define GCM_R 0xE100000000000000ULL

typedef struct {
    uint64_t hi[16];
    uint64_t lo[16];
} GHashTable;

/* last4[b] is what has to be XORed into the top of Z (shifted up 48 bits) when the 4 bits b fall off the end. */
static const uint64_t last4[16] = {
    0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
    0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0
};

static void makeGHashTable(GHashTable *table, const unsigned char *H) {
    uint64_t hi = WPA_GET_BE64(H);
    uint64_t lo = WPA_GET_BE64(H + 8);

    // Because the bits run backwards, the 4-bit value 8 (binary 1000) stands for 1, so table[8] = H
    table->hi[0] = 0;
    table->lo[0] = 0;
    table->hi[8] = hi;
    table->lo[8] = lo;

    // table[4] = H*x, table[2] = H*x^2, table[1] = H*x^3: shift right, folding back with R
    for (int i = 4; i > 0; i >>= 1) {
        uint64_t carry = -(lo & 1);  // all ones if a bit is about to fall off, otherwise all zeros
        lo = (lo >> 1) | (hi << 63);
        hi = (hi >> 1) ^ (GCM_R & carry);
        table->hi[i] = hi;
        table->lo[i] = lo;
    }

    // Multiplication distributes over XOR, so the other entries are XORs of those: table[5] = table[4] ^ table[1]
    for (int i = 2; i <= 8; i <<= 1) {
        for (int j = 1; j < i; j++) {
            table->hi[i + j] = table->hi[i] ^ table->hi[j];
            table->lo[i + j] = table->lo[i] ^ table->lo[j];
        }
    }
}

static void GFMult128(unsigned char *outputZ, const unsigned char *inputX, const GHashTable *table) {
    /* outputZ = inputX * H, where table was made from H. Goes through inputX from its last 4 bits to its first. */
    int nibble = inputX[15] & 0x0f;
    uint64_t hi = table->hi[nibble];  // the low half of the last byte starts Z off
    uint64_t lo = table->lo[nibble];

    for (int i = 15; i >= 0; i--) {
        for (int half = (i == 15) ? 1 : 0; half < 2; half++) {
            nibble = (half == 0) ? (inputX[i] & 0x0f) : (inputX[i] >> 4);

            // Z = Z * x^4: shift right by 4 and fold the 4 bits that fall off back in
            int fallenOff = lo & 0x0f;
            lo = (lo >> 4) | (hi << 60);
            hi = (hi >> 4) ^ (last4[fallenOff] << 48);

            // Z ^= nibble * H
            hi ^= table->hi[nibble];
            lo ^= table->lo[nibble];
        }
    }

    WPA_PUT_BE64(outputZ, hi);
    WPA_PUT_BE64(outputZ + 8, lo);
}


void GHASH(
    unsigned char *output,
    unsigned char *H,
    unsigned char *input, // X in algorithm, a whole number of blocks long
    unsigned long inputLength) {

        unsigned char Y[BLOCK_SIZE] = {0};
        unsigned long numOfBlocks = getNumOfBlocks(inputLength);
        GHashTable table;
        makeGHashTable(&table, H);

        for (unsigned long i = 0; i < numOfBlocks; i++) {
            xorTwoBlocks(Y, Y, input + (i * BLOCK_SIZE));
            GFMult128(Y, Y, &table);  // Y = Y * H in GF(2^128)
        }

        memcpy(output, Y, BLOCK_SIZE);

    }


void generatePreCounterBlockJ0(unsigned char J0[BLOCK_SIZE], unsigned char H[BLOCK_SIZE], unsigned char *iv, int ivLen) {
    if (ivLen == 12) {
        /* Prepare block J_0 = IV || 0^31 || 1    NB: [len(IV) = 96] */
        memcpy(J0, iv, ivLen);
        memset(J0 + ivLen, 0, BLOCK_SIZE - ivLen);
        J0[BLOCK_SIZE - 1] = 0x01;
    }

    else {
        /* J_0 = GHASH(IV || 0^(s+64) || [len(IV)]_64), where the zeros pad the IV to a whole number of blocks */
        unsigned long paddedIvLen = getNumOfBlocks(ivLen) * BLOCK_SIZE;
        unsigned long ghashInputLen = paddedIvLen + BLOCK_SIZE;
        unsigned char *ghashInput = calloc(ghashInputLen, 1);  // calloc: the padding must be zeros
        memcpy(ghashInput, iv, ivLen);
        WPA_PUT_BE64(ghashInput + ghashInputLen - 8, (unsigned long long) ivLen * 8);
        GHASH(J0, H, ghashInput, ghashInputLen);
        free(ghashInput);
    }
}


void generateCryptedText(unsigned char *ciphertext, unsigned char *J0, unsigned char *plaintext, unsigned char *expandedKey, unsigned long plaintextLen, int numOfRounds) {
    unsigned char J0_inc32[BLOCK_SIZE];
    memcpy(J0_inc32, J0, BLOCK_SIZE);
    inc32(J0_inc32);
    GCTR(ciphertext, J0_inc32, plaintext, expandedKey, plaintextLen, numOfRounds);
}


void generateTagInputBlockS(unsigned char S[BLOCK_SIZE], unsigned char H[BLOCK_SIZE], unsigned char *ciphertext, unsigned long plaintextLen, unsigned char *aad, unsigned long aadLen) {
    // Step 4 & 5: A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64
    // The zeros pad A and C to whole blocks, and the lengths take one more block
    unsigned long paddedAadLen = getNumOfBlocks(aadLen) * BLOCK_SIZE;
    unsigned long paddedCiphertextLen = getNumOfBlocks(plaintextLen) * BLOCK_SIZE;
    unsigned long tagInputTotalBytes = paddedAadLen + paddedCiphertextLen + BLOCK_SIZE;

    unsigned char *tagInput = calloc(tagInputTotalBytes, 1);  // calloc: the padding must be zeros
    memcpy(tagInput, aad, aadLen);
    memcpy(tagInput + paddedAadLen, ciphertext, plaintextLen);
    WPA_PUT_BE64(tagInput + tagInputTotalBytes - BLOCK_SIZE, (unsigned long long) aadLen * 8);
    WPA_PUT_BE64(tagInput + tagInputTotalBytes - 8, (unsigned long long) plaintextLen * 8);

    GHASH(S, H, tagInput, tagInputTotalBytes);

    free(tagInput);
}


void generateTag(unsigned char *tag, unsigned char J0[BLOCK_SIZE], unsigned char S[BLOCK_SIZE], unsigned char *expandedKey, unsigned int numOfRounds) {
    GCTR(tag, J0, S, expandedKey, BLOCK_SIZE, numOfRounds);
}


EXPORT void aesGCMEncrypt(
    const unsigned char *key,
    const unsigned char *plaintext,
    const unsigned char *aad,
    const unsigned char *iv,
    const int keySize,
    const long plaintextLen,
    const int aadLen,
    const int ivLen,
    unsigned char *ciphertext,
    unsigned char *tag) {

        // Setup
        int expandedKeySize;
        if (keySize == 16) {
            expandedKeySize = 176;
        } else if (keySize == 24) {
            expandedKeySize = 208;
        } else if (keySize == 32) {
            expandedKeySize = 240;
        }
        int numOfRounds = (expandedKeySize / 16) - 1;
        unsigned long numOfBlocks = getNumOfBlocks(plaintextLen);
        unsigned char *expandedKey = malloc(expandedKeySize);
        expandedKey = expandKey(key, keySize, expandedKey, expandedKeySize);

        // Step 1
        unsigned char H[BLOCK_SIZE] = {0}; // Hash subkey
        encryptBlock(H, expandedKey, numOfRounds);

        // Step 2:
        unsigned char J0[BLOCK_SIZE] = {0};
        generatePreCounterBlockJ0(J0, H, iv, ivLen);

        // Step 3:
        generateCryptedText(ciphertext, J0, plaintext, expandedKey, plaintextLen, numOfRounds);

        // Step 4 & 5:
        unsigned char S[BLOCK_SIZE] = {0};
        generateTagInputBlockS(S, H, ciphertext, plaintextLen, aad, aadLen);

        // Step 6:
        generateTag(tag, J0, S, expandedKey, numOfRounds);

        // Cleanup
        free(expandedKey);
    }


EXPORT bool aesGCMDecrypt(
    unsigned char *key,
    unsigned char *ciphertext,
    unsigned char *aad,
    unsigned char *iv,
    unsigned char *givenTag,
    int keySize,
    long ciphertextLen,
    int aadLen,
    int ivLen,
    unsigned char *plaintext,
    unsigned char *generatedTag) {

        // Setup
        int expandedKeySize;
        if (keySize == 16) {
            expandedKeySize = 176;
        } else if (keySize == 24) {
            expandedKeySize = 208;
        } else if (keySize == 32) {
            expandedKeySize = 240;
        }
        int numOfRounds = (expandedKeySize / 16) - 1;
        unsigned long numOfBlocks = getNumOfBlocks(ciphertextLen);
        unsigned char *expandedKey = malloc(expandedKeySize);
        expandedKey = expandKey(key, keySize, expandedKey, expandedKeySize);

        // Step 1:
        // This is supposed to check lengths of inputs, but we can skip that

        // Step 2
        unsigned char H[BLOCK_SIZE] = {0}; // Hash subkey
        encryptBlock(H, expandedKey, numOfRounds);

        // Step 3:
        unsigned char J0[BLOCK_SIZE] = {0};
        generatePreCounterBlockJ0(J0, H, iv, ivLen);

        // Step 5 & 6:
        unsigned char S[BLOCK_SIZE] = {0};
        generateTagInputBlockS(S, H, ciphertext, ciphertextLen, aad, aadLen);

        // Step 7 & 8:
        generateTag(generatedTag, J0, S, expandedKey, numOfRounds);
        if (memcmp(generatedTag, givenTag, BLOCK_SIZE) != 0) {
            free(expandedKey);
            return false;
        }

        // Step 4:
        generateCryptedText(plaintext, J0, ciphertext, expandedKey, ciphertextLen, numOfRounds);

        // Cleanup
        free(expandedKey);
        return true;
    }
    

