from __future__ import annotations

from dataclasses import dataclass
from typing import List

MAGIC = b"STEGO1"


@dataclass
class StegoConfig:
    start_bit: int
    period: int
    mode: str = "fixed"


def bytes_to_bits(data: bytes) -> List[int]:
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    return bits


def bits_to_bytes(bits: List[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("Bit length must be a multiple of 8.")
    out = bytearray()
    for i in range(0, len(bits), 8):
        value = 0
        for bit in bits[i:i+8]:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def build_header(message_bytes: bytes, ext: str) -> bytes:
    ext_clean = ext.encode("utf-8")
    if len(ext_clean) > 255:
        raise ValueError("Extension too long.")
    return MAGIC + len(message_bytes).to_bytes(4, "big") + len(ext_clean).to_bytes(1, "big") + ext_clean


def parse_header(payload: bytes):
    if payload[:len(MAGIC)] != MAGIC:
        raise ValueError("Magic header not found.")
    offset = len(MAGIC)
    message_len = int.from_bytes(payload[offset:offset+4], "big")
    offset += 4
    ext_len = payload[offset]
    offset += 1
    ext = payload[offset:offset+ext_len].decode("utf-8")
    offset += ext_len
    return message_len, ext, offset


def generate_periods(mode: str, base_period: int, count: int):
    if base_period <= 0:
        raise ValueError("Period must be positive.")
    if mode == "fixed":
        return [base_period] * count
    if mode == "cycle":
        cycle = [base_period, base_period + 8, base_period + 20]
        return [cycle[i % len(cycle)] for i in range(count)]
    if mode == "double":
        out, current = [], base_period
        for _ in range(count):
            out.append(current)
            current = base_period if current >= base_period * 4 else current * 2
        return out
    raise ValueError("Unsupported mode.")


def embed_message(carrier_bytes: bytes, message_bytes: bytes, message_ext: str, config: StegoConfig) -> bytes:
    payload = build_header(message_bytes, message_ext) + message_bytes
    payload_bits = bytes_to_bits(payload)
    carrier = bytearray(carrier_bytes)
    total_bits = len(carrier) * 8

    pos = config.start_bit
    periods = generate_periods(config.mode, config.period, len(payload_bits))
    positions = []
    for p in periods:
        if pos >= total_bits:
            break
        positions.append(pos)
        pos += p

    if len(positions) < len(payload_bits):
        raise ValueError("Carrier file is too small for this message.")

    for bit, bit_pos in zip(payload_bits, positions):
        byte_index = bit_pos // 8
        bit_index = 7 - (bit_pos % 8)
        if bit:
            carrier[byte_index] |= (1 << bit_index)
        else:
            carrier[byte_index] &= ~(1 << bit_index)
    return bytes(carrier)


def extract_message(carrier_bytes: bytes, config: StegoConfig):
    total_bits = len(carrier_bytes) * 8

    # First recover fixed-size prefix enough to learn extension length
    initial_bits = (len(MAGIC) + 5) * 8
    periods = generate_periods(config.mode, config.period, initial_bits)

    bits = []
    pos = config.start_bit
    for p in periods:
        if pos >= total_bits:
            raise ValueError("Carrier ended before header could be read.")
        byte_index = pos // 8
        bit_index = 7 - (pos % 8)
        bits.append((carrier_bytes[byte_index] >> bit_index) & 1)
        pos += p

    header_partial = bits_to_bytes(bits)
    if header_partial[:len(MAGIC)] != MAGIC:
        raise ValueError("Magic header not found. Wrong parameters or no hidden payload.")

    message_len = int.from_bytes(header_partial[len(MAGIC):len(MAGIC)+4], "big")
    ext_len = header_partial[len(MAGIC)+4]
    total_header_bits = (len(MAGIC) + 4 + 1 + ext_len) * 8
    total_payload_bits = total_header_bits + message_len * 8

    periods = generate_periods(config.mode, config.period, total_payload_bits)
    bits = []
    pos = config.start_bit
    for p in periods:
        if pos >= total_bits:
            raise ValueError("Carrier ended before full payload could be read.")
        byte_index = pos // 8
        bit_index = 7 - (pos % 8)
        bits.append((carrier_bytes[byte_index] >> bit_index) & 1)
        pos += p

    payload = bits_to_bytes(bits)
    msg_len, ext, payload_offset = parse_header(payload)
    return payload[payload_offset:payload_offset+msg_len], ext


def estimate_required_carrier_bits(message_bytes: bytes, ext: str) -> int:
    return len(build_header(message_bytes, ext) + message_bytes) * 8
