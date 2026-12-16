#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
THIRD_PARTY="${THIRD_PARTY:-$ROOT_DIR/third_party}"
JDK_DIR="$THIRD_PARTY/jdk"
GHIDRA_DIR="$THIRD_PARTY/ghidra"
GHIDRA_VER="11.2.1"
GHIDRA_DATE="20241105"
GHIDRA_HOME="$GHIDRA_DIR/ghidra_${GHIDRA_VER}_PUBLIC"

mkdir -p "$THIRD_PARTY"

# 1. Temurin JDK 21 (Linux x64)
if [ -x "$JDK_DIR/bin/java" ]; then
    echo "==> JDK 21 already installed at $JDK_DIR"
else
    echo "==> Downloading Temurin JDK 21 (Linux x64) ..."
    TMP_JDK="$THIRD_PARTY/temurin21.tar.gz"
    curl -fL "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jdk/hotspot/normal/eclipse" -o "$TMP_JDK"
    mkdir -p "$JDK_DIR"
    tar -xzf "$TMP_JDK" -C "$JDK_DIR" --strip-components=1
    rm -f "$TMP_JDK"
fi

# 2. Ghidra 11.2.1 PUBLIC
if [ -x "$GHIDRA_HOME/support/analyzeHeadless" ]; then
    echo "==> Ghidra ${GHIDRA_VER} already installed at $GHIDRA_HOME"
else
    echo "==> Downloading Ghidra ${GHIDRA_VER} PUBLIC ..."
    TMP_GHIDRA="$THIRD_PARTY/ghidra_${GHIDRA_VER}.zip"
    curl -fL "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VER}_build/ghidra_${GHIDRA_VER}_PUBLIC_${GHIDRA_DATE}.zip" -o "$TMP_GHIDRA"
    mkdir -p "$GHIDRA_DIR"
    unzip -q "$TMP_GHIDRA" -d "$GHIDRA_DIR"
    rm -f "$TMP_GHIDRA"
fi

# 3. quarkslab/ghidra-jieli (pi32v2 processor module)
clone_pinned() {
    local name="$1" url="$2" commit="$3"
    local dst="$THIRD_PARTY/$name"
    if [ ! -d "$dst/.git" ]; then
        echo "==> Cloning $name ..."
        git clone "$url" "$dst"
    fi
    git -C "$dst" fetch --all --tags || true
    git -C "$dst" checkout "$commit"
}

clone_pinned "ghidra-jieli" "https://github.com/quarkslab/ghidra-jieli.git" "e1bd0707874b77b759401555d24839ad43af1267"
clone_pinned "jielie"       "https://github.com/kagaimiq/jielie.git"       "1657d25e6e51df6b2c18cd55cfc576c4a6370c63"
clone_pinned "jl-uboot-tool" "https://github.com/kagaimiq/jl-uboot-tool.git" "adb3f18889e88ac512ce0a3c4d8cc3d3cb30696a"

# Install ghidra-jieli processor module into Ghidra/Processors/JieLi
PROC_DST="$GHIDRA_HOME/Ghidra/Processors/JieLi"
if [ ! -d "$PROC_DST" ]; then
    echo "==> Installing ghidra-jieli processor module into $PROC_DST ..."
    cp -r "$THIRD_PARTY/ghidra-jieli/JieLi" "$PROC_DST"
fi

echo ""
echo "RE toolchain ready in $THIRD_PARTY."
