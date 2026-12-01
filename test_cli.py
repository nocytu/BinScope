import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def inspect(path):
    return subprocess.run(
        [sys.argv[1], "inspect", str(path)], capture_output=True, text=True, check=False
    )


with tempfile.TemporaryDirectory() as root:
    path = Path(root) / "fixture"
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<HH", data, 132, 0x14C, 1)
    struct.pack_into("<H", data, 148, 224)
    struct.pack_into("<H", data, 152, 0x10B)
    header = 152 + 224
    data[header : header + 4] = b"UPX0"
    struct.pack_into("<II", data, header + 16, 256, 512)
    data[512:768] = bytes(range(256))
    path.write_bytes(data)
    valid = inspect(path)
    assert (
        valid.returncode == 0
        and "8.00" in valid.stdout
        and "[UPX name]" in valid.stdout
    ), valid
    path.write_bytes(data[:500])
    assert inspect(path).returncode != 0
    data = bytearray(64)
    data[:6] = b"\x7fELF\x02\x02"
    struct.pack_into(">H", data, 18, 62)
    path.write_bytes(data)
    result = inspect(path)
    assert result.returncode == 0 and "ELF64  machine=0x3e" in result.stdout, result
