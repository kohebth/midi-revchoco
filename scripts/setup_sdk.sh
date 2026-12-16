#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK_DIR="${SDK_DIR:-$ROOT_DIR/third_party/fw-AC63_BT_SDK}"
SDK_REPO="${SDK_REPO:-https://github.com/Jieli-Tech/fw-AC63_BT_SDK.git}"
SDK_COMMIT="fdc018de81629e21e594d677cf05f87d288be0f0"
PATCH_FILE="$ROOT_DIR/firmware/sdk_patches/ac63_bt_sdk_br25.patch"

mkdir -p "$(dirname "$SDK_DIR")"

if [ ! -d "$SDK_DIR/.git" ]; then
    echo "Cloning fw-AC63_BT_SDK into $SDK_DIR ..."
    git clone "$SDK_REPO" "$SDK_DIR"
fi

echo "Checking out pinned SDK commit $SDK_COMMIT ..."
git -C "$SDK_DIR" fetch --all --tags || true
git -C "$SDK_DIR" checkout "$SDK_COMMIT"

if git -C "$SDK_DIR" apply --check "$PATCH_FILE" 2>/dev/null; then
    echo "Applying $PATCH_FILE ..."
    git -C "$SDK_DIR" apply "$PATCH_FILE"
elif git -C "$SDK_DIR" apply --reverse --check "$PATCH_FILE" 2>/dev/null; then
    echo "SDK patch already applied."
else
    echo "ERROR: $PATCH_FILE does not apply cleanly to $SDK_DIR" >&2
    exit 1
fi

echo "SDK ready at $SDK_DIR"
echo ""
echo "Next: install the Linux pi32v2 clang toolchain into $ROOT_DIR/third_party/jieli_toolchain/"
echo "(e.g. from https://github.com/kagaimiq/jieli-linux-toolchains or set TOOL_DIR=/path/to/pi32v2/bin)."
