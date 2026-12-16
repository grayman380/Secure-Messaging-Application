'''
Reading SHAKE output a piece at a time.

ML-KEM and HQC both use SHAKE as an extendable-output function (XOF): absorb some input, then keep
squeezing out bytes, as many as the algorithm needs (sampling by rejection doesn't know in advance
how many that is). hashlib can only give all the output at once (digest(n)), so ShakeStream asks
for more than it has handed out so far whenever it runs low. SHAKE's output for a longer length
always starts with its output for a shorter one, so this gives exactly the bytes an incremental
squeeze would.

The methods follow FIPS 203, Section 4.1:
    ctx = XOF.Init()               stream = ShakeStream('shake_128')
    ctx = XOF.Absorb(ctx, str)     stream.absorb(str)
    (ctx, B) = XOF.Squeeze(ctx, z) B = stream.squeeze(z)

Input can also be given straight away, and read() is another name for squeeze():
    stream = ShakeStream('shake_128', seed)
    first_three = stream.read(3)
    next_three = stream.read(3)
'''

# Python Imports
import hashlib

# The block sizes ("rates") of SHAKE128 and SHAKE256 in bytes: the most each squeeze step gives
_RATES: dict[str, int] = {'shake_128': 168, 'shake_256': 136}


class ShakeStream:
    '''SHAKE128 or SHAKE256: absorb input, then squeeze output in order, a few bytes at a time.'''

    def __init__(self, algorithm: str, data: bytes = b'') -> None:
        '''XOF.Init, then XOF.Absorb of data if any is given.'''
        if algorithm not in _RATES:
            raise ValueError(f"algorithm must be one of {', '.join(_RATES)}")
        self._hash = hashlib.new(algorithm, data)
        self._buffer: bytes = b''
        self._position: int = 0
        self._squeezing: bool = False

    def absorb(self, data: bytes) -> None:
        '''XOF.Absorb: add more input. Absorbing twice is the same as absorbing both pieces joined.
        Not allowed once squeezing has started: SHAKE can't take more input after that.'''
        if self._squeezing:
            raise ValueError('cannot absorb after squeezing has started')
        self._hash.update(data)

    def squeeze(self, length: int) -> bytes:
        '''XOF.Squeeze: the next length bytes of output.'''
        if length < 0:
            raise ValueError('length must not be negative')
        self._squeezing = True
        end: int = self._position + length
        if end > len(self._buffer):
            # Ask for at least twice as much as before, so reading n bytes costs O(n) overall
            wanted: int = max(end, 2 * len(self._buffer), 4 * _RATES[self._hash.name])
            self._buffer = self._hash.digest(wanted) # pyright: ignore[reportCallIssue]
        output: bytes = self._buffer[self._position:end]
        self._position = end
        return output

    def read(self, length: int) -> bytes:
        '''Alias for squeeze.'''
        return self.squeeze(length)
