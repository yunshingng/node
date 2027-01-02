#!/usr/bin/env bash
set -Eeuo pipefail

TARGET_SHA="26aef1155cc92466bd1d9e462343737dc1dcb36a"
MSQUIC_ROOT="$RUNNER_TEMP/msquic"

sudo apt-get update
sudo apt-get install -y build-essential cmake perl zlib1g-dev libnuma-dev openssl python3 gdb

curl -fsSL https://dot.net/v1/dotnet-install.sh -o "$RUNNER_TEMP/dotnet-install.sh"
bash "$RUNNER_TEMP/dotnet-install.sh" --runtime dotnet --version 10.0.15 --install-dir "$DOTNET_ROOT"

git clone --filter=blob:none --no-checkout https://github.com/microsoft/msquic.git "$MSQUIC_ROOT"
git -C "$MSQUIC_ROOT" fetch --depth 1 origin "$TARGET_SHA"
git -C "$MSQUIC_ROOT" checkout --detach "$TARGET_SHA"
git -C "$MSQUIC_ROOT" submodule update --init --recursive
test "$(git -C "$MSQUIC_ROOT" rev-parse HEAD)" = "$TARGET_SHA"

cmake -S "$MSQUIC_ROOT" -B "$MSQUIC_ROOT/build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DQUIC_BUILD_SHARED=ON \
  -DQUIC_BUILD_TOOLS=OFF \
  -DQUIC_BUILD_TEST=OFF \
  -DQUIC_ENABLE_LOGGING=OFF
cmake --build "$MSQUIC_ROOT/build" --parallel 2

export MSQUIC_LIB_DIR="$MSQUIC_ROOT/build/bin/Release"
export LD_LIBRARY_PATH="$MSQUIC_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DOTNET_ROLL_FORWARD=LatestPatch
echo "MSQUIC_LIB_DIR=$MSQUIC_LIB_DIR" >> "$GITHUB_ENV"
echo "LD_LIBRARY_PATH=$LD_LIBRARY_PATH" >> "$GITHUB_ENV"
echo "DOTNET_ROLL_FORWARD=$DOTNET_ROLL_FORWARD" >> "$GITHUB_ENV"

dotnet build security-research/msquic-v2-retry-null-deref/MsQuicRetryE2E.csproj --configuration Release
