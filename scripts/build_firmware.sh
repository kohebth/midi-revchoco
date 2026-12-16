#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARENT_DIR="$(cd "$ROOT_DIR/.." && pwd)"

# Auto-detect SDK_DIR and TOOL_DIR (local third_party/ first, then parent workspace)
if [ -z "${SDK_DIR:-}" ]; then
    if [ -d "$ROOT_DIR/third_party/fw-AC63_BT_SDK" ]; then
        SDK_DIR="$ROOT_DIR/third_party/fw-AC63_BT_SDK"
    elif [ -d "$PARENT_DIR/third_party/fw-AC63_BT_SDK" ]; then
        SDK_DIR="$PARENT_DIR/third_party/fw-AC63_BT_SDK"
    else
        echo "ERROR: fw-AC63_BT_SDK not found. Run ./scripts/setup_sdk.sh or set SDK_DIR." >&2
        exit 1
    fi
fi

if [ -z "${TOOL_DIR:-}" ]; then
    for cand in \
        "$ROOT_DIR/third_party/jieli_toolchain"/jieli-linux-toolchains-*/pi32v2/bin \
        "$ROOT_DIR/third_party/jieli_toolchain/pi32v2/bin" \
        "$PARENT_DIR/third_party/jieli_toolchain"/jieli-linux-toolchains-*/pi32v2/bin; do
        if [ -x "$cand/clang" ]; then
            TOOL_DIR="$cand"
            break
        fi
    done
fi
if [ -z "${TOOL_DIR:-}" ] || [ ! -x "$TOOL_DIR/clang" ]; then
    echo "ERROR: pi32v2 toolchain not found. Set TOOL_DIR=/path/to/pi32v2/bin (see README.md)." >&2
    exit 1
fi

BUILD_DIR="${BUILD_DIR:-$ROOT_DIR/build}"
OUT_UFW="${OUT_UFW:-$BUILD_DIR/ChocolateFW.ufw}"
mkdir -p "$BUILD_DIR"

echo "==> Building sdk.elf (SDK_DIR=$SDK_DIR)"
ulimit -n 8096 2>/dev/null || true
CHOC_FW_REL="$(python3 -c 'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' "$ROOT_DIR/firmware" "$SDK_DIR/apps/spp_and_le/board/br25")"
make -C "$SDK_DIR/apps/spp_and_le/board/br25" -j4 \
    TOOL_DIR="$TOOL_DIR" \
    CHOC_FW_DIR="$CHOC_FW_REL" \
    RUN_POST_SCRIPT=true

TOOLS_DIR="$SDK_DIR/cpu/br25/tools"
ELF="$TOOLS_DIR/sdk.elf"

echo "==> Extracting app.bin (.text + .data + .data_code)"
"$TOOL_DIR/objcopy" -O binary -j .text "$ELF" "$BUILD_DIR/text.bin"
"$TOOL_DIR/objcopy" -O binary -j .data "$ELF" "$BUILD_DIR/data.bin"
"$TOOL_DIR/objcopy" -O binary -j .data_code "$ELF" "$BUILD_DIR/data_code.bin"
cat "$BUILD_DIR/text.bin" "$BUILD_DIR/data.bin" "$BUILD_DIR/data_code.bin" > "$BUILD_DIR/app.bin"

APP_SIZE=$(stat -c%s "$BUILD_DIR/app.bin")
MAX_SIZE=147456 # 0x24000 safe ceiling inside img1 0x25400 PRCT slot
echo "    app.bin = $APP_SIZE bytes (max safe = $MAX_SIZE bytes)"
if [ "$APP_SIZE" -gt "$MAX_SIZE" ]; then
    echo "ERROR: app.bin exceeds safe flash slot ($APP_SIZE > $MAX_SIZE)" >&2
    exit 1
fi

if [ -n "${STOCK_FWSC:-}" ]; then
    echo "==> Packing $OUT_UFW via template ($STOCK_FWSC + SDK ota.bin)"
    PYTHONPATH="$ROOT_DIR/tools" python3 - "$STOCK_FWSC" "$BUILD_DIR/app.bin" "$TOOLS_DIR/ota.bin" "$OUT_UFW" <<'PY'
import sys
from pathlib import Path
from jlufw.repack import repack_ufw

out = repack_ufw(
    Path(sys.argv[1]).read_bytes(),
    Path(sys.argv[2]).read_bytes(),
    root_key=0x980F,
    ota_bin=Path(sys.argv[3]).read_bytes(),
)
Path(sys.argv[4]).write_bytes(out)
print(f"    Wrote {sys.argv[4]} ({len(out)} bytes)")
PY
else
    echo "==> Packing standalone $OUT_UFW from SDK (uboot.boot + cfg_tool.bin + ota.bin, key 0x980F)"
    PYTHONPATH="$ROOT_DIR/tools" python3 - "$BUILD_DIR/app.bin" "$TOOLS_DIR/uboot.boot" "$TOOLS_DIR/ota.bin" "$TOOLS_DIR/cfg_tool.bin" "$OUT_UFW" <<'PY'
import sys
from pathlib import Path
from jlufw.builder import build_ufw

out = build_ufw(
    Path(sys.argv[1]).read_bytes(),
    Path(sys.argv[2]).read_bytes(),
    Path(sys.argv[3]).read_bytes(),
    Path(sys.argv[4]).read_bytes(),
    root_key=0x980F,
)
Path(sys.argv[5]).write_bytes(out)
print(f"    Wrote {sys.argv[5]} ({len(out)} bytes)")
PY
fi

echo "==> Verifying all CRCs in $OUT_UFW"
PYTHONPATH="$ROOT_DIR/tools" python3 -m jlufw --root-key 0x980f verify "$OUT_UFW"
