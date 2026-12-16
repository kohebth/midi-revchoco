#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
THIRD_PARTY="${THIRD_PARTY:-$ROOT_DIR/third_party}"
SDK_DIR="${SDK_DIR:-$THIRD_PARTY/fw-AC63_BT_SDK}"
SDK_REPO="${SDK_REPO:-https://github.com/Jieli-Tech/fw-AC63_BT_SDK.git}"
SDK_COMMIT="fdc018de81629e21e594d677cf05f87d288be0f0"
PATCH_FILE="$ROOT_DIR/firmware/sdk_patches/ac63_bt_sdk_br25.patch"
TOOLCHAIN_DIR="${TOOLCHAIN_DIR:-$THIRD_PARTY/jieli_toolchain}"

mkdir -p "$THIRD_PARTY"

# 1. Clone and patch fw-AC63_BT_SDK at pinned commit
if [ ! -d "$SDK_DIR/.git" ]; then
    echo "==> Cloning fw-AC63_BT_SDK into $SDK_DIR ..."
    git clone "$SDK_REPO" "$SDK_DIR"
fi

echo "==> Checking out pinned SDK commit $SDK_COMMIT ..."
git -C "$SDK_DIR" fetch --all --tags || true
git -C "$SDK_DIR" checkout "$SDK_COMMIT"

if git -C "$SDK_DIR" apply --check "$PATCH_FILE" 2>/dev/null; then
    echo "==> Applying $PATCH_FILE ..."
    git -C "$SDK_DIR" apply "$PATCH_FILE"
elif git -C "$SDK_DIR" apply --reverse --check "$PATCH_FILE" 2>/dev/null; then
    echo "==> SDK patch already applied."
else
    echo "ERROR: $PATCH_FILE does not apply cleanly to $SDK_DIR" >&2
    exit 1
fi

# 2. Download and extract Linux pi32v2 clang toolchain if missing
EXISTING_CLANG="$(find "$TOOLCHAIN_DIR" -maxdepth 4 -path '*/pi32v2/bin/clang' -type f 2>/dev/null | head -n 1 || true)"
if [ -n "$EXISTING_CLANG" ]; then
    echo "==> Linux pi32v2 toolchain already installed: $(dirname "$EXISTING_CLANG")"
else
    echo "==> Fetching latest jieli-linux-toolchains release ..."
    mkdir -p "$TOOLCHAIN_DIR"
    if [ -n "${TOOLCHAIN_URL:-}" ]; then
        DL_URL="$TOOLCHAIN_URL"
    else
        DL_URL="$(python3 - <<'PY'
import json, urllib.request
req = urllib.request.Request(
    "https://api.github.com/repos/kagaimiq/jieli-linux-toolchains/releases/latest",
    headers={"User-Agent": "midi-revchoco-setup"},
)
with urllib.request.urlopen(req, timeout=30) as resp:
    rel = json.load(resp)
for asset in rel.get("assets", []):
    name = asset.get("name", "")
    if name.endswith((".tar.xz", ".tar.gz", ".tgz")) and "x86_64" not in name.replace("x86_64", ""):
        print(asset["browser_download_url"])
        break
else:
    for asset in rel.get("assets", []):
        if asset.get("name", "").endswith((".tar.xz", ".tar.gz", ".tgz")):
            print(asset["browser_download_url"])
            break
PY
)"
    fi
    if [ -z "$DL_URL" ]; then
        echo "ERROR: Could not resolve jieli-linux-toolchains download URL. Set TOOLCHAIN_URL manually." >&2
        exit 1
    fi
    ARCHIVE="$TOOLCHAIN_DIR/$(basename "$DL_URL")"
    echo "    Downloading $DL_URL ..."
    curl -fL "$DL_URL" -o "$ARCHIVE"
    echo "    Extracting into $TOOLCHAIN_DIR ..."
    tar -xf "$ARCHIVE" -C "$TOOLCHAIN_DIR"
    rm -f "$ARCHIVE"
    EXISTING_CLANG="$(find "$TOOLCHAIN_DIR" -maxdepth 4 -path '*/pi32v2/bin/clang' -type f | head -n 1 || true)"
    if [ -z "$EXISTING_CLANG" ]; then
        echo "ERROR: pi32v2/bin/clang not found after extracting $ARCHIVE" >&2
        exit 1
    fi
    echo "==> Toolchain ready: $(dirname "$EXISTING_CLANG")"
fi

echo ""
echo "Setup complete. Run 'make test && make build' to compile ChocolateFW.ufw."
