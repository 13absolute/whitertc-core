#!/usr/bin/env bash
set -euo pipefail

# Build native binary for CentOS 8 / RHEL 8 (glibc 2.28) using GraalVM 25 in OracleLinux 8 container
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Building server native binary in Oracle Linux 8 container (glibc 2.28 compatible)..."

docker run --rm \
    --entrypoint /usr/bin/java \
    -v "$HOME/.gradle:/root/.gradle" \
    -v "$PROJECT_ROOT:/workspace:rw" \
    -w /workspace \
    -e "GRAALVM_HOME=/usr/lib64/graalvm/graalvm-community-java25" \
    -e "JAVA_HOME=/usr/lib64/graalvm/graalvm-community-java25" \
    ghcr.io/graalvm/native-image-community:25-ol8 \
    -jar /workspace/gradle/wrapper/gradle-wrapper.jar :server:nativeCompile --no-daemon --no-configuration-cache

docker run --rm -v "$PROJECT_ROOT:/workspace" alpine chown -R "$(id -u):$(id -g)" /workspace/core/build /workspace/server/build /workspace/build 2>/dev/null || true

if [ -f "$PROJECT_ROOT/server/build/native/nativeCompile/white-proxy-server" ]; then
    cp -f "$PROJECT_ROOT/server/build/native/nativeCompile/white-proxy-server" "$PROJECT_ROOT/server/build/native/nativeCompile/whitertc-server"
fi

echo "==> Build complete: $PROJECT_ROOT/server/build/native/nativeCompile/whitertc-server"
