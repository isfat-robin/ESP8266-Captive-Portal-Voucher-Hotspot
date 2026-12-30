# Build the one-file 4 MB flash image:
#   firmware.bin @ 0x000000 + littlefs.bin @ 0x300000 + 0xFF fill
#
# Usage (from the project root, after `pio run` and `pio run -t buildfs`):
#   python scripts/make_full_bin.py [--build-dir DIR] [--out FILE]
#
# Default input : .pio/build/nodemcuv2/firmware.bin
#                 .pio/build/nodemcuv2/littlefs.bin
# Default output: bin/FAMHOTSPOT-NodeMCU-4MB-full.bin

import argparse
import hashlib
import os

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BUILD = os.path.join(PROJECT_DIR, ".pio", "build", "nodemcuv2")
DEFAULT_OUT = os.path.join(PROJECT_DIR, "bin", "FAMHOTSPOT-NodeMCU-4MB-full.bin")

FLASH_SIZE = 4 * 1024 * 1024   # 4 MB
FS_OFFSET = 0x300000           # 1 MB LittleFS at 0x300000 (see platformio.ini layout)
APP_LIMIT = FS_OFFSET          # firmware must end before the filesystem starts


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description="Build the merged 4 MB FAMHOTSPOT flash image.")
    ap.add_argument("--build-dir", default=DEFAULT_BUILD,
                    help="directory containing firmware.bin and littlefs.bin")
    ap.add_argument("--out", default=DEFAULT_OUT, help="output merged .bin path")
    args = ap.parse_args()

    fw_path = os.path.join(args.build_dir, "firmware.bin")
    fs_path = os.path.join(args.build_dir, "littlefs.bin")
    for p in (fw_path, fs_path):
        if not os.path.isfile(p):
            raise SystemExit("Missing build output: %s\nBuild first with: pio run -e nodemcuv2 && pio run -e nodemcuv2 -t buildfs" % p)

    with open(fw_path, "rb") as f:
        fw = f.read()
    with open(fs_path, "rb") as f:
        fs = f.read()

    if len(fw) > APP_LIMIT:
        raise SystemExit("firmware.bin (%d B) overlaps the filesystem at 0x%06X" % (len(fw), FS_OFFSET))
    if FS_OFFSET + len(fs) > FLASH_SIZE:
        raise SystemExit("littlefs.bin (%d B) does not fit in 4 MB flash at 0x%06X" % (len(fs), FS_OFFSET))
    if len(fs) == 0:
        raise SystemExit("littlefs.bin is empty")

    img = bytearray(b"\xFF" * FLASH_SIZE)
    img[0:len(fw)] = fw
    img[FS_OFFSET:FS_OFFSET + len(fs)] = fs

    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "wb") as f:
        f.write(img)

    # Sanity checks on the written image
    with open(args.out, "rb") as f:
        written = f.read()
    assert len(written) == FLASH_SIZE
    assert written[0:len(fw)] == fw
    assert written[FS_OFFSET:FS_OFFSET + len(fs)] == fs
    assert all(b == 0xFF for b in written[len(fw):FS_OFFSET])
    assert all(b == 0xFF for b in written[FS_OFFSET + len(fs):])

    print("firmware : %d bytes @ 0x000000  sha256 %s" % (len(fw), sha256_file(fw_path)))
    print("littlefs : %d bytes @ 0x%06X  sha256 %s" % (len(fs), FS_OFFSET, sha256_file(fs_path)))
    print("merged   : %d bytes -> %s" % (len(img), args.out))
    print("sha256   : %s" % sha256_file(args.out))


if __name__ == "__main__":
    main()
