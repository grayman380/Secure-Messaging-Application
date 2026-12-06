'''
Author: Ben Ross
Date: 29/12/21
Outline:
A file holding function for compressing and decompressing data using a standard
huffman tree. Building and storing custom trees is undesirable for this application
as most messages will be short and storing the tree will actually cause the compressed
text to be larger than the uncompressed text.'''

# Python Imports
from collections import Counter

# Global Variables
STANDARD_TREE: dict[int, str] = {
    32: '010', 101: '0001', 116: '0110', 97: '1001', 111: '1011', 105: '1100', 110: '1101', 114: '1111', 115: '00000',
    104: '01110', 108: '10000', 100: '11100', 99: '000010', 117: '001000', 109: '001010', 93: '001101', 91: '001110',
    112: '011111', 103: '100011', 102: '101000', 10: '101011', 121: '111011', 119: '0000111', 98: '0010011',
    44: '0011000', 39: '0011001', 46: '0011111', 118: '1010010', 59: '00100100', 107: '00111100', 38: '01111000',
    124: '01111011', 49: '10001001', 47: '10001010', 61: '10100110', 65: '10101000', 48: '10101001', 67: '10101011',
    84: '11101000', 45: '11101001', 58: '11101011', 73: '000011000', 83: '000011001', 63: '001011001', 113: '001011010',
    50: '001011011', 60: '001011100', 62: '001011101', 57: '001011111', 120: '001111011', 42: '011110010',
    66: '011110011', 41: '011110100', 40: '011110101', 69: '100010001', 77: '100010110', 80: '100010111',
    68: '101001111', 72: '101010100', 82: '111010101', 70: '0000110100', 71: '0000110101', 53: '0000110110',
    51: '0000110111', 78: '0010010101', 56: '0010010110', 52: '0010010111', 76: '0010110000', 54: '0010110001',
    87: '0010111101', 55: '0011110100', 79: '0011110101', 122: '1000100001', 106: '1010011101', 125: '1010101011',
    123: '1110101000', 85: '1110101001', 74: '00100101000', 75: '00101111001', 34: '10001000000', 95: '10100111000',
    86: '10100111001', 35: '10101010100', 33: '001001010011', 89: '001011110001', 90: '100010000011',
    92: '0010010100100', 37: '0010111100000', 81: '1000100000101', 88: '1010101010100', 233: '1010101010110',
    43: '00100101001010', 225: '10101010101011', 9: '001001010010111', 237: '001011110000101', 36: '001011110000110',
    94: '100010000010000', 243: '100010000010010', 246: '101010101010100', 126: '101010101011110',
    252: '101010101011111', 228: '0010010100101100', 232: '1000100000100010', 176: '1000100000100110',
    250: '00100101001011011', 178: '00101111000010000', 241: '00101111000010001', 231: '00101111000010010',
    201: '00101111000010011', 230: '00101111000011101', 240: '00101111000011110', 224: '10001000001000110',
    248: '10001000001001110', 234: '10001000001001111', 235: '10101010101010110', 183: '10101010101110010',
    244: '10101010101110011', 227: '10101010101110101', 215: '10101010101110110', 229: '001011110000111000',
    226: '001011110000111110', 193: '100010000010001110', 163: '101010101010101000', 160: '101010101010101001',
    96: '101010101010101110', 239: '101010101011100000', 238: '101010101011100001', 253: '101010101011101000',
    64: '101010101011101110', 223: '0010010100101101001', 242: '0010010100101101011', 254: '0010111100001110011',
    245: '1000100000100011110', 179: '1010101010101010100', 198: '1010101010101010101', 236: '1010101010101011110',
    189: '1010101010101011111', 214: '1010101010111000100', 197: '1010101010111000101', 175: '1010101010111000111',
    251: '1010101010111010010', 249: '1010101010111011110', 199: '00100101001011010000', 216: '00100101001011010001',
    206: '00100101001011010100', 196: '00100101001011010101', 167: '00101111000011100100', 177: '00101111000011100101',
    211: '00101111000011111110', 220: '10001000001000111110', 174: '10001000001000111111', 205: '10101010101010101101',
    180: '10101010101010101110', 222: '10101010101110001100', 181: '10101010101110100111', 188: '10101010101110111111',
    187: '001011110000111111011', 171: '001011110000111111110', 218: '101010101010101011000',
    185: '101010101010101011110', 172: '101010101011100011010', 192: '101010101011101001100',
    208: '0010111100001111110000', 200: '0010111100001111110010', 247: '0010111100001111110011',
    194: '0010111100001111110100', 169: '0010111100001111110101', 255: '1010101010101010111110',
    161: '1010101010101010111111', 191: '1010101010111000110111', 173: '1010101010111010011010',
    186: '1010101010111011111000', 195: '1010101010111011111010', 162: '1010101010111011111011',
    204: '00101111000011111100010', 202: '00101111000011111111100', 209: '00101111000011111111110',
    203: '00101111000011111111111', 190: '10101010101010101100100', 182: '10101010101110001101100',
    165: '10101010101110001101101', 213: '10101010101110100110111', 210: '10101010101110111110010',
    221: '10101010101110111110011', 217: '001011110000111111000110', 207: '001011110000111111111010',
    168: '001011110000111111111011', 170: '101010101010101011001010', 164: '101010101010101011001011',
    219: '101010101010101011001100', 212: '101010101010101011001101', 184: '1010101010101010110011100',
    166: '1010101010101010110011101', 151: '00101111000011111100011101', 148: '001011110000111111000111100',
    146: '001011110000111111000111101', 157: '0010111100001111110001111100', 156: '0010111100001111110001111101',
    159: '0010111100001111110001111110', 158: '0010111100001111110001111111', 134: '1010101010101010110011110000',
    133: '1010101010101010110011110001', 136: '1010101010101010110011110010', 135: '1010101010101010110011110011',
    130: '1010101010101010110011110100', 129: '1010101010101010110011110101', 132: '1010101010101010110011110110',
    131: '1010101010101010110011110111', 142: '1010101010101010110011111000', 141: '1010101010101010110011111001',
    144: '1010101010101010110011111010', 143: '1010101010101010110011111011', 138: '1010101010101010110011111100',
    137: '1010101010101010110011111101', 140: '1010101010101010110011111110', 139: '1010101010101010110011111111',
    23: '1010101010111010011011000000', 22: '1010101010111010011011000001', 25: '1010101010111010011011000010',
    24: '1010101010111010011011000011', 19: '1010101010111010011011000100', 18: '1010101010111010011011000101',
    21: '1010101010111010011011000110', 20: '1010101010111010011011000111', 31: '1010101010111010011011001000',
    30: '1010101010111010011011001001', 128: '1010101010111010011011001010', 127: '1010101010111010011011001011',
    27: '1010101010111010011011001100', 26: '1010101010111010011011001101', 29: '1010101010111010011011001110',
    28: '1010101010111010011011001111', 5: '1010101010111010011011010000', 4: '1010101010111010011011010001',
    7: '1010101010111010011011010010', 6: '1010101010111010011011010011', 1: '1010101010111010011011010100',
    0: '1010101010111010011011010101', 3: '1010101010111010011011010110', 2: '1010101010111010011011010111',
    15: '1010101010111010011011011000', 14: '1010101010111010011011011001', 17: '1010101010111010011011011010',
    16: '1010101010111010011011011011', 11: '1010101010111010011011011100', 8: '1010101010111010011011011101',
    13: '1010101010111010011011011110', 12: '1010101010111010011011011111', 153: '00101111000011111100011100000',
    152: '00101111000011111100011100001', 155: '00101111000011111100011100010', 154: '00101111000011111100011100011',
    147: '00101111000011111100011100100', 145: '00101111000011111100011100101', 150: '00101111000011111100011100110',
    149: '00101111000011111100011100111'
}
INVERSE_STANDARD_TREE: dict[str, int] = {value: key for key, value in STANDARD_TREE.items()}
INT_TO_BIN: dict[int, str] = {i: format(i, '08b') for i in range(256)}
BIN_TO_INT: dict[str, int] = {value: key for key, value in INT_TO_BIN.items()}
LOOKUP_BITS: int = 16  # codes up to this long are decoded with one table lookup


class Node():
    '''The Node Class'''
    def __init__(self, frequency: int, character: int | None = None):
        self.character: int | None = character
        self.frequency: int = frequency
        self.huffman_code: str = ''
        self.left: Node | None = None
        self.right: Node | None = None

    def __repr__(self):
        char_rep: str = 'None' if self.character is None else chr(self.character)
        return f'{char_rep}, {self.frequency}, {self.huffman_code}'

    def __lt__(self, other):
        return self.frequency < other.frequency


#####################################################################################
# SHARED FUNCTIONS
def bits_to_bytes(bits: str) -> bytes:
    '''Turns a string of 0s and 1s (a multiple of 8 long) into bytes.'''
    return int(bits, 2).to_bytes(len(bits) // 8, 'big') if bits else b''


def bytes_to_bits(data: bytes) -> str:
    '''Turns bytes into a string of 0s and 1s, 8 per byte.'''
    return format(int.from_bytes(data, 'big'), f'0{len(data) * 8}b') if data else ''


def padding_for(bit_count: int) -> int:
    '''How many 0s to add to bit_count bits to make a whole number of bytes (0 to 7).'''
    return -bit_count % 8


def find_huffman_codes(root: Node | None) -> tuple[dict[int, str], str]:
    '''Finds the huffman codes for each character'''
    dict_tree: dict[int, str] = {}

    def preorder_traversal(root: Node | None, current_code: str, str_tree) -> str:
        if root is not None:
            if root.character is not None:  # the root is a leaf node
                root.huffman_code = current_code
                dict_tree[root.character] = root.huffman_code
                str_tree += '1' + INT_TO_BIN[root.character]
            else:
                str_tree += '0'
                str_tree = preorder_traversal(root.left, current_code+'0', str_tree)
                str_tree = preorder_traversal(root.right, current_code+'1', str_tree)
        return str_tree

    str_tree: str = preorder_traversal(root, '', '')
    return dict_tree, str_tree


#####################################################################################
# COMPRESSOR FUNCTIONS
def create_huffman_tree(data: bytes) -> Node:
    '''Analyses the frequency of the data, then builds a huffman tree. Returns the root node.'''
    frequency_list: list[Node] = [Node(freq, char) for char, freq in Counter(data).items()]
    frequency_list.sort(key=lambda x: x.character if x.character is not None else 0, reverse=True)  # alphabetically
    frequency_list.sort(key=lambda x: x.frequency, reverse=True)  # sort by frequency

    # With only one distinct byte, its code would be empty, so pair it with an unused byte to give it a 1 bit code
    if len(frequency_list) == 1:
        only: Node = frequency_list[0]
        assert only.character is not None
        frequency_list.append(Node(0, (only.character + 1) % 256))

    # Main loop for building the tree
    while len(frequency_list) > 1:  # while there are still two trees to combine
        node1: Node = frequency_list[-2]
        node2: Node = frequency_list[-1]
        frequency_sum: int = node1.frequency + node2.frequency
        subtree_root: Node = Node(frequency_sum)

        subtree_root.left = node1
        subtree_root.right = node2

        frequency_list = frequency_list[:-2]  # remove the last two characters
        frequency_list.append(subtree_root)
        frequency_list.sort(key=lambda x: x.frequency, reverse=True)  # sort by frequency

    return frequency_list[0]  # return the root of the tree


def compress_with_custom_tree(data: bytes) -> bytes:
    '''Builds a custom tree according to the byte freqencies of the data
    and encode the tree into the message'''
    root: Node = create_huffman_tree(data)
    tree: dict[int, str]
    str_tree: str
    tree, str_tree = find_huffman_codes(root)

    # Use the tree dict to replace the bytes with the proper encoding and join
    compressed_data: str = ''.join(map(tree.__getitem__, data))

    # custom tree flag + tree size + tree + compressed data, padded to a whole number of bytes
    tree_size: str = format(len(str_tree), '016b')
    body: str = '1' + tree_size + str_tree + compressed_data
    padding_size: int = padding_for(len(body))

    # Combine the padding length, custom tree flag, tree size and tree, compressed data, and padding
    return bits_to_bytes(INT_TO_BIN[padding_size] + body + '0' * padding_size)


def compress_with_standard_tree(data: bytes) -> bytes:
    '''Takes some data as bytes, compresses and returns it using huffman encoding
    from a standard tree.'''
    compressed_data: str = ''.join(map(STANDARD_TREE.__getitem__, data))

    # standard tree flag + compressed data, padded to a whole number of bytes
    body: str = '0' + compressed_data
    padding_size: int = padding_for(len(body))
    return bits_to_bytes(INT_TO_BIN[padding_size] + body + '0' * padding_size)


def compress(data: bytes, build_own_tree: bool = False) -> bytes:
    '''Compresses some data using huffman encoding. Includes flag for whether or not
    to use a custom huffman tree based on the freuqencies of this data, or to use a
    standard huffman tree.'''
    if not data:
        return b''
    if build_own_tree:
        return compress_with_custom_tree(data)
    return compress_with_standard_tree(data)


#####################################################################################
# DECOMPRESSOR FUNCTIONS
def rebuild_huffman_tree(str_tree: str) -> Node:
    '''Rebuilds a huffman tree from its string representation (see find_huffman_codes).'''
    root: Node = Node(0)
    stack: list[Node] = [root]
    idx: int = 0

    while idx < len(str_tree):
        if not stack:
            raise ValueError('The huffman tree is malformed.')
        current_node: Node = stack.pop()

        if str_tree[idx] == '0':  # not a character: give it two children, to be filled in left first
            current_node.left = Node(0)
            current_node.right = Node(0)
            stack.append(current_node.right)
            stack.append(current_node.left)
        else:  # a character
            character: str = str_tree[idx+1:idx+9]
            if len(character) != 8:
                raise ValueError('The huffman tree is malformed.')
            current_node.character = BIN_TO_INT[character]
            idx += 8
        idx += 1

    if stack:
        raise ValueError('The huffman tree is malformed.')
    return root


def decode(bits: str, codes: dict[int, str]) -> bytes:
    '''Decodes a string of huffman coded bits, given each byte's code.'''
    max_length: int = max(map(len, codes.values()))
    lookup_bits: int = min(max_length, LOOKUP_BITS)

    # For every possible lookup_bits long chunk, the byte its first code stands for and that code's length
    table: dict[int, tuple[int, int]] = {}
    long_codes: dict[str, int] = {}
    for byte, code in codes.items():
        if len(code) > lookup_bits:
            long_codes[code] = byte
            continue
        free_bits: int = lookup_bits - len(code)
        first: int = int(code, 2) << free_bits
        for chunk in range(first, first + (1 << free_bits)):
            table[chunk] = (byte, len(code))

    padded: str = bits + '0' * max_length  # so the last chunk is never short
    decoded: bytearray = bytearray()
    position: int = 0
    while position < len(bits):
        found: tuple[int, int] | None = table.get(int(padded[position:position + lookup_bits], 2))
        if found is None:  # a code longer than lookup_bits
            found = next(((long_codes[code], length) for length in range(lookup_bits + 1, max_length + 1)
                          if (code := padded[position:position + length]) in long_codes), None)
            if found is None:
                raise ValueError('The compressed data is corrupt.')
        decoded.append(found[0])
        position += found[1]

    if position != len(bits):
        raise ValueError('The compressed data is corrupt.')
    return bytes(decoded)


def decompress(data: bytes) -> bytes:
    '''Takes some data compressed using huffman encoding, decompresses it, then returns it.
    Raises ValueError if the data is not valid compressed data.'''
    if not data:
        return b''
    full_binary: str = bytes_to_bits(data)
    padding_size: int = int(full_binary[:8], 2)
    if len(full_binary) < 9 or padding_size > 7:
        raise ValueError('The compressed data is corrupt.')
    end: int = len(full_binary) - padding_size

    codes: dict[int, str]
    if full_binary[8] == '1':  # custom tree
        tree_size: int = int(full_binary[9:25], 2)
        if 25 + tree_size > end:
            raise ValueError('The compressed data is corrupt.')
        codes = find_huffman_codes(rebuild_huffman_tree(full_binary[25:25 + tree_size]))[0]
        compressed_data: str = full_binary[25 + tree_size:end]
    else:
        codes = STANDARD_TREE
        compressed_data = full_binary[9:end]

    return decode(compressed_data, codes)


def testing():
    from time import perf_counter

    with open('crypto/TestFiles/md.txt', 'rb') as file:
        doc = file.read()

    # Compression
    start = perf_counter()
    comp: bytes = compress(doc, True)
    comp_time: float = perf_counter() - start
    comp_rate: float = len(doc) / comp_time
    print(f'Compression: {comp_time:.3f} secs at {comp_rate:,.2f} bytes/second')

    # Decompression
    start = perf_counter()
    decomp: bytes = decompress(comp)
    decomp_time: float = perf_counter() - start
    decomp_rate: float = len(decomp) / decomp_time
    print(f'Decompression: {decomp_time:.3f} secs at {decomp_rate:,.2f} bytes/second')

    outcome: bool = doc == decomp

    assert outcome

    percentage_saved: float = (len(doc) - len(comp)) / len(doc) * 100
    print()
    print(f'Old Length: {len(doc):,} bytes, New Length: {len(comp):,} bytes')
    print(f'Percentage Saved: {percentage_saved:.3f}%')


if __name__ == '__main__':
    import os
    os.system('clear')

    testing()
