"""
Pure Python PCAP (libpcap) file reader and writer.
Requires zero external dependencies. Supports both big-endian and little-endian captures.
"""

import struct
import time
from typing import Generator, Tuple, Optional, BinaryIO
from ..models import ParsedPacket
from ..dissectors.packet_parser import parse_packet

# Standard Libpcap Magic Numbers
PCAP_MAGIC_SAME_ENDIAN = 0xA1B2C3D4
PCAP_MAGIC_SWAPPED_ENDIAN = 0xD4C3B2A1
PCAP_MAGIC_NANO_SAME = 0xA1B23C4D
PCAP_MAGIC_NANO_SWAPPED = 0x4D3CB2A1


class PCAPReader:
    """Reads standard .pcap files and parses raw packet frames."""

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.file: Optional[BinaryIO] = None
        self.endianness = "<"  # default little endian
        self.is_nanosecond = False
        self.link_type = 1  # 1 = Ethernet (DLT_EN10MB)
        self.snaplen = 65535

    def open(self):
        self.file = open(self.filepath, "rb")
        self._read_global_header()

    def close(self):
        if self.file:
            self.file.close()
            self.file = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def _read_global_header(self):
        """Parse 24-byte libpcap global header."""
        header_bytes = self.file.read(24)
        if len(header_bytes) < 24:
            raise ValueError(f"File {self.filepath} is too short to be a valid PCAP.")

        magic = struct.unpack("!I", header_bytes[:4])[0]
        if magic == 0xA1B2C3D4:
            self.endianness = ">"
            self.is_nanosecond = False
        elif magic == 0xD4C3B2A1:
            self.endianness = "<"
            self.is_nanosecond = False
        elif magic == 0xA1B23C4D:
            self.endianness = ">"
            self.is_nanosecond = True
        elif magic == 0x4D3CB2A1:
            self.endianness = "<"
            self.is_nanosecond = True
        else:
            raise ValueError(f"Unrecognized PCAP magic number: 0x{magic:08x}")

        magic, v_maj, v_min, thiszone, sigfigs, snaplen, network = struct.unpack(
            f"{self.endianness}IHHiIII", header_bytes
        )
        self.link_type = network
        self.snaplen = snaplen

    def read_packets(self) -> Generator[ParsedPacket, None, None]:
        """Yield ParsedPacket objects from the open PCAP file."""
        packet_id = 1
        while True:
            pkt_hdr_bytes = self.file.read(16)
            if len(pkt_hdr_bytes) < 16:
                break

            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
                f"{self.endianness}IIII", pkt_hdr_bytes
            )

            raw_packet = self.file.read(incl_len)
            if len(raw_packet) < incl_len:
                break

            timestamp = float(ts_sec) + (ts_usec / 1e9 if self.is_nanosecond else ts_usec / 1e6)
            parsed = parse_packet(raw_packet, packet_id=packet_id, timestamp=timestamp, link_type=self.link_type)
            yield parsed
            packet_id += 1


class PCAPWriter:
    """Writes standard .pcap files with standard libpcap global header."""

    def __init__(self, filepath: str, link_type: int = 1, snaplen: int = 65535):
        self.filepath = filepath
        self.link_type = link_type
        self.snaplen = snaplen
        self.file: Optional[BinaryIO] = None

    def open(self):
        self.file = open(self.filepath, "wb")
        # Global header: 24 bytes in little-endian format
        # magic=0xa1b2c3d4, v_maj=2, v_min=4, tz=0, sigfigs=0, snaplen, network
        global_header = struct.pack(
            "<IHHiIII",
            0xA1B2C3D4,  # magic
            2,           # version_major
            4,           # version_minor
            0,           # thiszone
            0,           # sigfigs
            self.snaplen,
            self.link_type
        )
        self.file.write(global_header)

    def write_packet(self, raw_bytes: bytes, timestamp: Optional[float] = None):
        """Write raw packet bytes with 16-byte record header."""
        if not self.file:
            raise RuntimeError("PCAPWriter file is not open.")

        if timestamp is None:
            timestamp = time.time()

        ts_sec = int(timestamp)
        ts_usec = int((timestamp - ts_sec) * 1_000_000)
        incl_len = len(raw_bytes)
        orig_len = incl_len

        record_header = struct.pack(
            "<IIII",
            ts_sec,
            ts_usec,
            incl_len,
            orig_len
        )
        self.file.write(record_header)
        self.file.write(raw_bytes)

    def close(self):
        if self.file:
            self.file.flush()
            self.file.close()
            self.file = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
