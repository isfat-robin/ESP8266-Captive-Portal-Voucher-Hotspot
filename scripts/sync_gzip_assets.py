# PlatformIO pre-build action: keep data/*.html.gz in sync with data/*.html.
#
# The web server prefers a pre-gzipped sibling (path + ".gz") when the browser
# sends Accept-Encoding: gzip (see sendHtmlFile in src/web/WebUtil.h). That
# cuts admin.html (~190 KB -> ~50 KB) and index.html (~62 KB -> ~17 KB) on the
# wire, which matters a lot on the ESP8266's tiny heap. The files must be
# deterministic (mtime=0, no embedded filename) so rebuilds only change when
# the HTML actually changes.
#
# Runs before every `platformio run` / `platformio run -t buildfs`, so the
# LittleFS image always picks up the fresh compressed copies. Can also be run
# standalone: `python scripts/sync_gzip_assets.py`.

import gzip
import os

project_dir = None
try:
    Import("env")  # noqa: F821  (provided by PlatformIO's SCons environment)
    project_dir = env.subst("$PROJECT_DIR")  # noqa: F821
except Exception:
    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    data_dir = os.path.join(project_dir, "data")
    if os.path.isdir(data_dir):
        for name in sorted(os.listdir(data_dir)):
            if not name.lower().endswith(".html"):
                continue
            src = os.path.join(data_dir, name)
            dst = src + ".gz"
            if os.path.isfile(dst) and os.path.getmtime(dst) >= os.path.getmtime(src):
                continue
            with open(src, "rb") as f:
                raw = f.read()
            buf = gzip.compress(raw, compresslevel=9, mtime=0)
            tmp = dst + ".tmp"
            with open(tmp, "wb") as f:
                f.write(buf)
            os.replace(tmp, dst)
            print("[gzip] %s: %d -> %d bytes" % (name, len(raw), len(buf)))
except Exception as exc:  # never break the build because of asset gzip
    print("[gzip] skipped: %s" % exc)
