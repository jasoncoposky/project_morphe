#include "morphe/morphe.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

struct BenchResult {
    std::string name;
    double ns_per_op;
    double p50_ns;
    double p99_ns;
    uint64_t sink;
};

template <typename Fn>
BenchResult run_bench(const std::string& name, int warmup_rounds, int timed_rounds, int ops_per_round, Fn&& fn) {
    uint64_t sink = 0;
    for (int r = 0; r < warmup_rounds; ++r) {
        sink ^= fn();
    }
    std::vector<double> round_ns;
    round_ns.reserve(timed_rounds);
    for (int r = 0; r < timed_rounds; ++r) {
        auto t0 = Clock::now();
        sink ^= fn();
        auto t1 = Clock::now();
        double ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / static_cast<double>(ops_per_round);
        round_ns.push_back(ns);
    }
    std::sort(round_ns.begin(), round_ns.end());
    double med = round_ns[round_ns.size() / 2];
    double p99 = round_ns[static_cast<size_t>((round_ns.size() - 1) * 0.99)];
    return {name, med, med, p99, sink};
}

} // namespace

int main() {
#ifdef LITE3CPP_USE_TELOS
    const char* mode = "TELOS";
#else
    const char* mode = "CPP";
#endif
    constexpr int kKeys = 10000;
    std::vector<std::string> keys;
    std::vector<std::string> vals;
    keys.reserve(kKeys);
    vals.reserve(kKeys);
    for (int i = 0; i < kKeys; ++i) {
        keys.push_back("field_key_" + std::to_string(i));
        vals.push_back("payload_value_number_" + std::to_string(i));
    }

    std::vector<BenchResult> results;

    // 1. B-tree set_i64 (10k inserts + splits)
    results.push_back(run_bench("set_i64_10k", 2, 7, kKeys, [&]() -> uint64_t {
        morphe::Buffer buf;
        buf.reserve(4 * 1024 * 1024);
        buf.init_object();
        for (int i = 0; i < kKeys; ++i) {
            buf.set_i64(0, keys[i], static_cast<int64_t>(i));
        }
        return static_cast<uint64_t>(buf.size());
    }));

    // Prepare populated i64 buffer for read / update / iterate
    morphe::Buffer i64_buf;
    i64_buf.reserve(4 * 1024 * 1024);
    i64_buf.init_object();
    for (int i = 0; i < kKeys; ++i) {
        i64_buf.set_i64(0, keys[i], static_cast<int64_t>(i));
    }

    // 2. Zero-copy try_get_i64 (10k x 10 = 100k lookups)
    results.push_back(run_bench("try_get_i64_100k", 2, 7, kKeys * 10, [&]() -> uint64_t {
        auto view = i64_buf.view();
        uint64_t sum = 0;
        for (int rep = 0; rep < 10; ++rep) {
            for (int i = 0; i < kKeys; ++i) {
                auto v = view.try_get_i64(0, keys[i]);
                if (v) sum += static_cast<uint64_t>(*v);
            }
        }
        return sum;
    }));

    // 3. In-place i64 mutation (10k overwrites on existing B-tree)
    results.push_back(run_bench("in_place_update_i64_10k", 2, 7, kKeys, [&]() -> uint64_t {
        morphe::Buffer copy = i64_buf;
        for (int i = 0; i < kKeys; ++i) {
            copy.set_i64(0, keys[i], static_cast<int64_t>(i * 3 + 1));
        }
        return static_cast<uint64_t>(copy.size());
    }));

    // 4. B-tree set_str (10k string inserts)
    results.push_back(run_bench("set_str_10k", 2, 7, kKeys, [&]() -> uint64_t {
        morphe::Buffer buf;
        buf.reserve(8 * 1024 * 1024);
        buf.init_object();
        for (int i = 0; i < kKeys; ++i) {
            buf.set_str(0, keys[i], vals[i]);
        }
        return static_cast<uint64_t>(buf.size());
    }));

    morphe::Buffer str_buf;
    str_buf.reserve(8 * 1024 * 1024);
    str_buf.init_object();
    for (int i = 0; i < kKeys; ++i) {
        str_buf.set_str(0, keys[i], vals[i]);
    }

    // 5. Zero-copy try_get_str (10k x 10 = 100k lookups)
    results.push_back(run_bench("try_get_str_100k", 2, 7, kKeys * 10, [&]() -> uint64_t {
        auto view = str_buf.view();
        uint64_t sum = 0;
        for (int rep = 0; rep < 10; ++rep) {
            for (int i = 0; i < kKeys; ++i) {
                auto v = view.try_get_str(0, keys[i]);
                if (v) sum += v->size();
            }
        }
        return sum;
    }));

    // 6. Zero-allocation Iterator full 10k traversal
    results.push_back(run_bench("iterate_10k", 2, 9, kKeys, [&]() -> uint64_t {
        uint64_t count = 0;
        for (auto it = i64_buf.begin(0); it != i64_buf.end(0); ++it) {
            count += it.key().size();
        }
        return count;
    }));

    // 7. JSON parse + serialize roundtrip (500-field document x 200)
    morphe::Buffer json_src;
    json_src.init_object();
    for (int i = 0; i < 500; ++i) {
        json_src.set_str(0, keys[i], vals[i]);
    }
    const std::string doc_json = morphe::json::to_json_string(json_src, 0);

    results.push_back(run_bench("json_from_string_500f", 2, 7, 100, [&]() -> uint64_t {
        uint64_t total = 0;
        for (int r = 0; r < 100; ++r) {
            auto b = morphe::json::from_json_string(doc_json);
            total += b.size();
        }
        return total;
    }));

    results.push_back(run_bench("json_to_string_500f", 2, 7, 100, [&]() -> uint64_t {
        uint64_t total = 0;
        for (int r = 0; r < 100; ++r) {
            auto s = morphe::json::to_json_string(json_src, 0);
            total += s.size();
        }
        return total;
    }));

    // 8. Realistic Morphe micro-mix: read-modify-write on medium document (1,000 docs x 10 ops = 10k)
    const std::string rec_json =
        R"({"id":"obj_0001","owner":"alice","group":"hipaa_phi","size":1048576,"checksum":"a94a8fe5ccb19ba61c4c0873d391e987","replicas":3,"tier":"hot","active":true})";
    morphe::Buffer rec_buf = morphe::json::from_json_string(rec_json);

    results.push_back(run_bench("rmw_metadata_doc", 2, 9, 50000, [&]() -> uint64_t {
        morphe::Buffer work = rec_buf;
        uint64_t acc = 0;
        for (int i = 0; i < 50000; ++i) {
            auto view = work.view();
            auto sz = view.try_get_i64(0, "size");
            auto rep = view.try_get_i64(0, "replicas");
            auto owner = view.try_get_str(0, "owner");
            acc += (sz ? *sz : 0) + (rep ? *rep : 0) + (owner ? owner->size() : 0);
            if ((i & 3) == 0) {
                work.set_i64(0, "size", (sz ? *sz : 0) + 1);
            }
        }
        return acc;
    }));

    for (const auto& r : results) {
        std::cout << "BENCH|" << mode << "|" << r.name << "|"
                  << std::fixed << std::setprecision(2) << r.ns_per_op
                  << "|" << r.p99_ns << "|" << (r.sink & 0xffff) << "\n";
    }
    return 0;
}
