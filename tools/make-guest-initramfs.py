"""Create a minimal static test init overlay for the OpenWrt Malta initramfs."""

from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def newc(entries):
    result = bytearray()
    for inode, (name, mode, data) in enumerate(entries + [("TRAILER!!!", 0, b"")], 1):
        encoded_name = name.encode() + b"\0"
        rdev_major, rdev_minor = (5, 1) if name == "dev/console" else (0, 0)
        fields = [
            inode, mode, 0, 0, 1, 0, len(data), 0, 0,
            rdev_major, rdev_minor, len(encoded_name), 0
        ]
        result.extend(("070701" + "".join(f"{value:08x}" for value in fields)).encode())
        result.extend(encoded_name)
        result.extend(b"\0" * (-len(result) % 4))
        result.extend(data)
        result.extend(b"\0" * (-len(result) % 4))
    return bytes(result)


for endian in ["le", "be"]:
    archive = newc([
        ("dev", 0o40755, b""),
        ("dev/console", 0o20600, b""),
        ("init", 0o100755, (ROOT / "build" / "toolchain" / f"test-init-{endian}").read_bytes()),
    ])
    path = ROOT / "build" / "toolchain" / f"guest-{endian}-overlay.cpio"
    path.write_bytes(archive)
    print(path, path.stat().st_size)
