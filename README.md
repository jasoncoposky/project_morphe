<p align="center">
  <img src="assets/project_morphe_banner.jpeg" alt="Project Morphe Banner" width="100%" />
</p>

# Project Morphe

A **Telos-verified, zero-copy mutable B-tree binary serialization library** and C++20 API (evolved from the [lite3.io](https://lite3.io/) format).

## Quick Start

```bash
git clone git@github.com:jasoncoposky/project_morphe.git && cd project_morphe
./bootstrap.sh
```

`./bootstrap.sh` builds the **11-module Z3-verified Telos core** (`telos/telos.workspace.json`, compiled via Telos 1.0.0 with `-O3 --lto`), resolves `yyjson` automatically (local sibling checkout or FetchContent), builds in Release mode, and runs the full CTest & differential oracle suite.

Or run CMake presets directly (`default`, `auto`, `cpp-only`):

```bash
cmake --preset default && cmake --build --preset default && ctest --preset default
```

## Architecture & Telos Verification

`project_morphe` compiles its entire B-tree core from **11 formally verified Telos modules** (`telos/modules/`, **2,370/2,370 Z3 VCs**, 51 loops, 600 slice bounds, **1.065x geomean faster than legacy C++ `lite3-cpp`**):

| Module | Role |
| :--- | :--- |
| `morphe_hash` | DJB2 key hashing & collision-free prehashed key helpers |
| `morphe_hex` | Fast constant-width hex encoding/decoding |
| `morphe_key_tag` | Compact variable-length key tag encoding/decoding |
| `morphe_node_layout` | Packed 96-byte B-tree node headers, slot offsets, and alignment math |
| `morphe_btree_read` | Zero-copy B-tree lookup (unrolled 7-slot speculative scan), fused `get_i64`/`get_str` & `*_by_name` decoders |
| `morphe_node_write` | In-place node slot insertion, overwrite, and split primitives |
| `morphe_btree_write` | Mutable B-tree insert, update, split, tombstone erase, and compaction |
| `morphe_btree_fast` | Fast-path B-tree insert, split, and in-place `i64` overwrite kernels |
| `morphe_fast_by_name` | LTO-inlined single-call hash + fast insert/update entry points for runtime keys |
| `morphe_iter` | Zero-allocation `Iterator` / `ViewIterator` traversal & leaf-draining `morphe_iter_next_batch` |
| `morphe_iter_typed` | Leaf-draining 32-byte typed batch iterator (`morphe_iter_next_typed_batch`) with pre-decoded scalar/string payloads for JSON export |

Verify the Telos workspace standalone at any time:

```bash
telos ws verify --dir telos
```

## Assurance Scope

All 78 Telos functions are memory/bounds-safe (3,390 VCs, 0 failed). 3 carry `strong` functional contracts, 7 `partial`, 68 safety-only, so byte-level codec correctness rests on tests and parity checks rather than proofs. Trusted, not proven: ~8.1k LOC of C++ wrapper and fallback code. See [ASSURANCE.md](https://github.com/jasoncoposky/project_dendron/blob/main/docs/ASSURANCE.md).

## Features
*   **Z3-Verified Telos Core (`telos/`)**: Formal bounds, alignment, and memory-safety contracts proved by Z3 and compiled directly to LLVM 18 `-O3` + LTO native static archives.
*   **Modern C++20 Zero-Copy API**: Include `<morphe/morphe.hpp>` (`namespace morphe`, `morphe::Buffer`, `morphe::BufferView`, `morphe::Document`, `morphe::Value`, `morphe::Object`, `morphe::Array`, `morphe::json`, `morphe::utils`, `morphe::literals`) with compile-time key hashing (`"key"_hk`).
*   **Backwards-Compatible CMake & Header Shims**: Exposes `morphe::morphe` / `morphe` as primary CMake targets while retaining a `lite3-cpp` target alias for smooth downstream migration.
*   **Zero-Parse & In-Place Mutation**: Read/Modify/Write directly on wire buffers, tombstone `erase()` + `compact()`, aligned binary slabs (`set_bytes_aligned_uninitialized` / `try_get_bytes_mut`), and scratch-reusing `from_json_into()`.

## Ecosystem Architecture

| Component | Repo | Role in the Stack |
| :--- | :--- | :--- |
| **Morphe** | `project_morphe` (`morphe::morphe`) | Telos-verified, zero-copy mutable B-tree binary format & C++20 API (`<morphe/morphe.hpp>`) |
| **MorpheKV** | `project_morphekv` (`morphekv::engine`) | Telos-native persistent geo-distributed key-value store with direct append-only WAL & zero-copy shard scans |
| **MorpheKVG** | `project_morphekvg` (`morphekvg::engine`) | Telos-native federated sharded property graph mesh with bifurcated native adjacency substrate & SIMD filtering |
| **Dendron** | `project_dendron` | Zero-allocation active-data compute substrate: AST/bytecode VM, zero-copy lenses, Active Objects & synthesis |
| **Insight** | `project_insight` | Generalized code indexer, CFG/DFG/SDG static analysis (IFDS/IDE/Concurrency), and C++ → Telos migration bridge |
| **Lithos** | `project_lithos` | Split-plane data management control plane with Merkle dataset versioning, POSIX/S3/iRODS access & policy sets |
| **Telos** | `project_telos` | Proof-carrying AST-to-LLVM 18 synthesis compiler & Z3/IFDS/borrow verification engine (zero Clang dependency) |
| **Prisma** | `project_prisma` | Standalone ESM multi-lens `<prisma-canvas>` Web Component visualizing Lithos, Dendron, Telos & MorpheKVG graphs |

## Quick Usage

```cmake
target_link_libraries(my_app PRIVATE morphe::morphe)
```

```cpp
#include <morphe/morphe.hpp>

using namespace morphe::literals;

morphe::Document doc;
doc.root_obj()["version"] = static_cast<int64_t>(1);
auto view = doc.buffer().view();
auto ver = view.try_get_i64(0, "version"_hk);
std::string json = morphe::json::to_json_string(doc.buffer());
```

## CMake Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `MORPHE_USE_TELOS` | `ON` | Link the Z3-verified Telos 11-module static core (`ON`, `AUTO`, or `OFF`). |
| `TELOS_ROOT` | `../project_telos` (if present) | Optional path to `project_telos` containing `cmake/TelosMacros.cmake` (falls back to `find_package(Telos)` / `~/.local/lib/cmake/Telos`). |
| `YYJSON_DIR` | `../yyjson` (if present) | Optional path to a local `yyjson` checkout; fetches `yyjson 0.10.0` via `FetchContent` when absent. |
| `MORPHE_DISABLE_OBSERVABILITY` | `ON` | Compile out observability hooks for zero-cost hot paths. |
| `MORPHE_BUILD_TESTS` | `OFF` (ON when top-level) | Build unit tests, differential oracle tests, examples, and benchmarks. |
| `MORPHE_BUILD_COMPARE_BENCHMARK` | `OFF` | Build the optional 6-library head-to-head comparison benchmark (`benchmark/compare_benchmark.cpp`). |
