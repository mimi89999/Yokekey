# cbor.py - CBOR encoder/decoder (RFC 8949 subset).
# Maps use CTAP2 canonical key ordering (§6).

import struct


# Encoder
def _head(major, value):
    """Encode a CBOR initial byte + argument."""
    m = major << 5
    if value < 24:
        return bytes([m | value])
    if value < 0x100:
        return bytes([m | 24, value])
    if value < 0x10000:
        return struct.pack(">BH", m | 25, value)
    if value < 0x1_0000_0000:
        return struct.pack(">BL", m | 26, value)
    return struct.pack(">BQ", m | 27, value)


def encode(obj):
    """Encode a Python object into canonical CBOR bytes."""
    # bool before int -- bool subclasses int in Python
    if isinstance(obj, bool):
        return b'\xf5' if obj else b'\xf4'

    if obj is None:
        return b'\xf6'

    if isinstance(obj, int):
        if obj >= 0:
            return _head(0, obj)
        return _head(1, -1 - obj)

    if isinstance(obj, (bytes, bytearray)):
        return _head(2, len(obj)) + bytes(obj)

    if isinstance(obj, str):
        raw = obj.encode('utf-8')
        return _head(3, len(raw)) + raw

    if isinstance(obj, (list, tuple)):
        body = b''.join(encode(item) for item in obj)
        return _head(4, len(obj)) + body

    if isinstance(obj, dict):
        pairs = [(encode(k), encode(v)) for k, v in obj.items()]
        pairs.sort(key=lambda p: (len(p[0]), p[0]))
        body = b''.join(ek + ev for ek, ev in pairs)
        return _head(5, len(obj)) + body

    raise TypeError("CBOR encode: unsupported type {}".format(type(obj).__name__))


# Decoder
class _Decoder:
    """Stateful byte-stream reader that decodes one CBOR item at a time."""
    __slots__ = ('buf', 'pos')

    def __init__(self, data):
        self.buf = data
        self.pos = 0

    def _read(self, n):
        end = self.pos + n
        if end > len(self.buf):
            raise ValueError("CBOR: unexpected end of data")
        chunk = self.buf[self.pos:end]
        self.pos = end
        return chunk

    def _uint(self, info):
        if info < 24:
            return info
        if info == 24:
            return self._read(1)[0]
        if info == 25:
            return struct.unpack(">H", self._read(2))[0]
        if info == 26:
            return struct.unpack(">L", self._read(4))[0]
        if info == 27:
            return struct.unpack(">Q", self._read(8))[0]
        raise ValueError("CBOR: reserved additional info {}".format(info))

    def decode_one(self):
        ib = self._read(1)[0]
        major = ib >> 5
        info = ib & 0x1F

        if major == 0:
            return self._uint(info)

        if major == 1:
            return -1 - self._uint(info)

        if major == 2:
            return bytes(self._read(self._uint(info)))

        if major == 3:
            return self._read(self._uint(info)).decode('utf-8')

        if major == 4:
            return [self.decode_one() for _ in range(self._uint(info))]

        if major == 5:
            m = {}
            for _ in range(self._uint(info)):
                k = self.decode_one()
                v = self.decode_one()
                m[k] = v
            return m

        if major == 6:
            # Tag: unwrap and return inner item
            self._uint(info)
            return self.decode_one()

        # major 7: simple values and floats
        if info == 20:
            return False
        if info == 21:
            return True
        if info == 22:
            return None
        if info == 23:          # undefined
            return None
        if info == 25:
            return _half_to_float(struct.unpack(">H", self._read(2))[0])
        if info == 26:
            return struct.unpack(">f", self._read(4))[0]
        if info == 27:
            return struct.unpack(">d", self._read(8))[0]

        raise ValueError("CBOR: unsupported simple value {}".format(info))


def decode(data):
    """Decode a single CBOR item from bytes."""
    return _Decoder(data).decode_one()


def decode_from(data, offset=0):
    """Decode one item at *offset*, return (value, bytes_consumed)."""
    dec = _Decoder(memoryview(data)[offset:] if offset else data)
    value = dec.decode_one()
    return value, dec.pos


# IEEE 754 binary16
def _half_to_float(raw):
    sign = -1.0 if raw & 0x8000 else 1.0
    exp = (raw >> 10) & 0x1F
    mant = raw & 0x3FF
    if exp == 0:
        return sign * (2.0 ** -14) * (mant / 1024.0)
    if exp == 31:
        return sign * (float('inf') if mant == 0 else float('nan'))
    return sign * (2.0 ** (exp - 15)) * (1.0 + mant / 1024.0)
