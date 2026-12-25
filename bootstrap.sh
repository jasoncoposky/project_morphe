#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PRESET="default"
RUN_TESTS=1

usage() {
    cat <<'EOF'
Usage: ./bootstrap.sh [OPTIONS]

Configure, build, and test Project Morphe in a single command.

Options:
  --preset <default|auto|cpp-only>   Select CMake preset (default: default)
  --auto                             Shorthand for --preset auto (MORPHE_USE_TELOS=AUTO)
  --cpp-only                         Shorthand for --preset cpp-only (MORPHE_USE_TELOS=OFF)
  --no-test                          Skip running CTest after building
  -h, --help                         Show this help message and exit

Presets:
  default   Release build requiring the Z3-verified Telos 9-module core (build-default/)
  auto      Release build auto-enabling Telos when available, else C++20 fallback (build-auto/)
  cpp-only  Release build using pure C++20 fallback without Telos (build-cpp/)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --preset)
            if [[ $# -lt 2 ]]; then
                echo "Error: --preset requires an argument (default|auto|cpp-only)" >&2
                exit 1
            fi
            PRESET="$2"
            shift 2
            ;;
        --preset=*)
            PRESET="${1#*=}"
            shift
            ;;
        --auto)
            PRESET="auto"
            shift
            ;;
        --cpp-only)
            PRESET="cpp-only"
            shift
            ;;
        --no-test)
            RUN_TESTS=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            echo "Run './bootstrap.sh --help' for usage." >&2
            exit 1
            ;;
    esac
done

case "${PRESET}" in
    default)
        BUILD_DIR="build-default"
        USE_TELOS="ON"
        ;;
    auto)
        BUILD_DIR="build-auto"
        USE_TELOS="AUTO"
        ;;
    cpp-only)
        BUILD_DIR="build-cpp"
        USE_TELOS="OFF"
        ;;
    *)
        echo "Error: invalid preset '${PRESET}'. Expected one of: default, auto, cpp-only." >&2
        exit 1
        ;;
esac

if ! command -v cmake >/dev/null 2>&1; then
    echo "Error: 'cmake' is required but was not found in PATH." >&2
    exit 1
fi

cd "${ROOT_DIR}"

if command -v ninja >/dev/null 2>&1; then
    GENERATOR_DESC="Ninja (CMakePresets.json)"
    echo "==> Configuring Project Morphe (preset: ${PRESET}, generator: Ninja)..."
    cmake --preset "${PRESET}"

    echo "==> Building Project Morphe (preset: ${PRESET})..."
    cmake --build --preset "${PRESET}"

    if [[ "${RUN_TESTS}" -eq 1 ]]; then
        echo "==> Running CTest (preset: ${PRESET})..."
        ctest --preset "${PRESET}" --output-on-failure
    fi
else
    GENERATOR_DESC="CMake default generator (ninja not found)"
    echo "Note: 'ninja' not found in PATH; falling back to default CMake generator."
    echo "==> Configuring Project Morphe (preset: ${PRESET}, build dir: ${BUILD_DIR})..."
    cmake -S "${ROOT_DIR}" -B "${ROOT_DIR}/${BUILD_DIR}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DMORPHE_BUILD_TESTS=ON \
        -DMORPHE_USE_TELOS="${USE_TELOS}"

    echo "==> Building Project Morphe (${BUILD_DIR})..."
    cmake --build "${ROOT_DIR}/${BUILD_DIR}" --parallel "$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

    if [[ "${RUN_TESTS}" -eq 1 ]]; then
        echo "==> Running CTest (${BUILD_DIR})..."
        ctest --test-dir "${ROOT_DIR}/${BUILD_DIR}" --output-on-failure
    fi
fi

if grep -q "morphe_telos_differential_test" "${ROOT_DIR}/${BUILD_DIR}/CTestTestfile.cmake" 2>/dev/null; then
    CORE_STATUS="Telos Z3-verified 9-module core"
else
    CORE_STATUS="Pure C++20 fallback"
fi

if [[ "${RUN_TESTS}" -eq 1 ]]; then
    TEST_STATUS="passed"
else
    TEST_STATUS="skipped (--no-test)"
fi

echo ""
echo "========================================"
echo " Project Morphe bootstrap complete"
echo "----------------------------------------"
echo " Preset    : ${PRESET}"
echo " Generator : ${GENERATOR_DESC}"
echo " Build dir : ${BUILD_DIR}/"
echo " Core      : ${CORE_STATUS}"
echo " Tests     : ${TEST_STATUS}"
echo "========================================"
