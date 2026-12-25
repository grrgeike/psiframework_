#include <bits/stdc++.h>
#include <ctime>
#include <omp.h>
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Common/Aligned.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <cryptoTools/Network/Channel.h>
#include <cryptoTools/Network/IOService.h>
#include <cryptoTools/Network/Session.h>
#include <libOTe/TwoChooseOne/IknpOtExtReceiver.h>
#include <libOTe/TwoChooseOne/IknpOtExtSender.h>
#include <libOTe/TwoChooseOne/SoftSpokenOT/SoftSpokenMalOtExt.h>
using namespace std;
using namespace osuCrypto;

// ============================================================
// PF-MPSI prototype: Multi-party version with row-block commitment
// Roles:
//   P1 is the leader.
//   P2 ... Pl are senders.
//   The server performs pre-screening over blinded tuple tokens.
//
// Main changes from two-party version:
//   1. Replace Alice/Bob with vector<PartyData> parties.
//   2. Each party builds its own row-block commitment Com_i.
//   3. Server pre-screening keeps tokens appearing in all parties.
//   4. Phase II exact matching requires the same token to appear in all parties.
//   5. Verification is row-level and performed separately for each sender.
// ============================================================

// =============== 小工具（计时与哈希） ===============
struct TTimer {
    chrono::high_resolution_clock::time_point s;
    void tic(){ s = chrono::high_resolution_clock::now(); }
    long toc_ms() const {
        auto e = chrono::high_resolution_clock::now();
        return chrono::duration_cast<chrono::milliseconds>(e - s).count();
    }
};

static inline uint64_t splitmix64(uint64_t x){
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static inline uint64_t H64(uint64_t x){
    return splitmix64(x);
}

static inline uint64_t H64_pair(uint64_t a, uint64_t b){
    return H64(a ^ (b + 0x9e3779b97f4a7c15ULL + (a << 6) + (a >> 2)));
}

static inline uint64_t H64_4(uint64_t a, uint64_t b, uint64_t c, uint64_t d){
    return H64_pair(H64_pair(a, b), H64_pair(c, d));
}

static inline uint64_t pack_u32_pair(uint32_t a, uint32_t b){
    return (uint64_t(a) << 32) | uint64_t(b);
}

static inline size_t ceil_sqrt_size_t(size_t n){
    if(n <= 1) return 1;
    size_t r = (size_t)ceil(sqrt((long double)n));
    while(r > 1 && (r - 1) > n / (r - 1)) --r;
    while(r < n / r || r * r < n) ++r;
    return r;
}

static inline uint32_t row_id_of(size_t idx, size_t row_size){
    return (uint32_t)(idx / row_size);
}

static inline double ceil_log2_double(double x){
    if(x <= 1.0) return 0.0;
    return ceil(log2(x));
}

static inline double expected_occupied_rows(double balls, double rows){
    if(rows <= 0.0 || balls <= 0.0) return 0.0;
    return rows * (1.0 - exp(balls * log1p(-1.0 / rows)));
}

static inline uint64_t reduce_goldilocks(__uint128_t x){
    constexpr uint64_t c = 0xffffffffULL;
    constexpr uint64_t p = 0xffffffff00000001ULL;
    const uint64_t lo = static_cast<uint64_t>(x);
    const uint64_t hi = static_cast<uint64_t>(x >> 64);
    __uint128_t r = static_cast<__uint128_t>(lo) + static_cast<__uint128_t>(hi) * c;
    r = static_cast<uint64_t>(r) + static_cast<__uint128_t>(static_cast<uint64_t>(r >> 64)) * c;
    r = static_cast<uint64_t>(r) + static_cast<__uint128_t>(static_cast<uint64_t>(r >> 64)) * c;
    if(r >= p) r -= p;
    return static_cast<uint64_t>(r);
}
// =============== 线性哈希族 h_j(x) ===============
struct LinearHash {
    uint64_t a, b, P, m;
    uint64_t reciprocal_m = 0;
    void set_modulus(uint64_t modulus){
        m = modulus;
        reciprocal_m = modulus == 1 ? numeric_limits<uint64_t>::max()
            : static_cast<uint64_t>(((__uint128_t)1 << 64) / modulus);
    }
    inline uint64_t operator()(uint64_t x) const {
        __uint128_t t = (__uint128_t)a * x + b;
        const uint64_t modP = reduce_goldilocks(t);
        if(m == 1) return 0;
        const uint64_t quotient = static_cast<uint64_t>((static_cast<__uint128_t>(modP) * reciprocal_m) >> 64);
        uint64_t remainder = modP - quotient * m;
        if(remainder >= m) remainder -= m;
        return remainder;
    }
};

struct PublicParams {
    uint64_t lambda, kappa, P;
    LinearHash h1, h2;
    double p_false;
};

// =============== I/O：读取数据（每行一个字符串→哈希到64bit） ===============
static bool load_lines(const string& path, size_t Nmax, vector<uint64_t>& out){
    ifstream fin(path);
    if(!fin.is_open()) return false;

    string line;
    size_t cnt = 0;
    out.clear();
    out.reserve(min<size_t>(Nmax, 1ULL << 20));

    while(cnt < Nmax && getline(fin, line)){
        if(line.empty()) continue;
        uint64_t x = H64_pair(0xABCDEFu, std::hash<string>{}(line));
        out.push_back(x);
        cnt++;
    }
    return true;
}

static size_t calc_mi(size_t ni, double p){
    if(ni == 0) return 1;
    if(!(p > 0.0 && p < 1.0)) throw invalid_argument("false-positive rate must be in (0,1)");
    const double m = -2.0 * double(ni) / log(1.0 - sqrt(p));
    return static_cast<size_t>(max(1.0, ceil(m)));
}

struct UploadTuple {
    uint32_t u1, u2;
};

static inline uint64_t derive_bin_mask(uint64_t seed, size_t bin){
    return H64_pair(seed, static_cast<uint64_t>(bin) ^ 0x4d4c455f42494eULL);
}

static pair<size_t, size_t> refinement_positions(
    uint64_t x, const LinearHash& h1, const LinearHash& h2, size_t slot_count
){
    const size_t u1 = static_cast<size_t>(h1(x) % slot_count);
    size_t u2 = static_cast<size_t>(h2(x) % slot_count);
    if(u1 == u2) u2 = (u2 + 1) % slot_count;
    return {u1, u2};
}

// The paper's binary code is not implemented in this prototype.  This helper
// models its linear equation D(x)=x over 64-bit words, so it is useful only for
// checking the protocol flow and algebra, not for cryptographic security.
static vector<uint64_t> solve_leader_slots(
    const vector<uint64_t>& xs,
    const LinearHash& h1,
    const LinearHash& h2,
    size_t slot_count,
    mt19937_64& rng,
    bool compact_active_bins,
    vector<pair<size_t, size_t>>& positions_by_item,
    vector<size_t>& occupied_bins
){
    struct Edge { size_t to, next; uint64_t value; };
    const size_t no_edge = numeric_limits<size_t>::max();
    const size_t visited_marker = no_edge - 1;
    vector<size_t> head(slot_count, no_edge);
    vector<Edge> edges;
    edges.reserve(xs.size() * 2);
    occupied_bins.clear();
    occupied_bins.reserve(min(slot_count, xs.size() * 2));
    vector<uint64_t> D(slot_count, 0);
    positions_by_item.resize(xs.size());
    if(!compact_active_bins){
        for(uint64_t& value : D) value = rng();
    }
    for(size_t i = 0; i < xs.size(); ++i){
        const uint64_t x = xs[i];
        const auto positions = refinement_positions(x, h1, h2, slot_count);
        const size_t u = positions.first;
        const size_t v = positions.second;
        positions_by_item[i] = positions;
        if(head[u] == no_edge) occupied_bins.push_back(u);
        edges.push_back(Edge{v, head[u], x});
        head[u] = edges.size() - 1;
        if(head[v] == no_edge) occupied_bins.push_back(v);
        edges.push_back(Edge{u, head[v], x});
        head[v] = edges.size() - 1;
    }

    vector<pair<size_t, size_t>> stack;
    stack.reserve(occupied_bins.size());
    for(size_t root : occupied_bins){
        if(head[root] == visited_marker) continue;
        const size_t root_edges = head[root];
        head[root] = visited_marker;
        if(compact_active_bins) D[root] = rng();
        stack.clear();
        stack.emplace_back(root, root_edges);
        while(!stack.empty()){
            const auto [u, first_edge] = stack.back();
            stack.pop_back();
            for(size_t edge_idx = first_edge; edge_idx != no_edge; edge_idx = edges[edge_idx].next){
                const size_t v = edges[edge_idx].to;
                const uint64_t x = edges[edge_idx].value;
                const uint64_t proposed = D[u] ^ x;
                if(head[v] != visited_marker){
                    const size_t v_edges = head[v];
                    head[v] = visited_marker;
                    D[v] = proposed;
                    stack.emplace_back(v, v_edges);
                } else if(D[v] != proposed){
                    throw runtime_error("leader PaXoS equations are inconsistent; retry refinement hashes");
                }
            }
        }
    }
    return D;
}

struct OTCallStats {
    string protocol;
    uint64_t ot_count = 0;
    uint64_t logical_ot_count = 0;
    uint64_t full_grid_ot_count = 0;
    size_t active_slot_count = 0;
    chrono::nanoseconds elapsed{0};
};

static OTCallStats g_ot_call_stats;
static chrono::nanoseconds g_paxos_slot_solve_elapsed{0};
static chrono::nanoseconds g_p1_active_bins_elapsed{0};
static chrono::nanoseconds g_p1_ot_envelope_elapsed{0};
static chrono::nanoseconds g_p1_mask_expand_elapsed{0};
static chrono::nanoseconds g_p1_tag_generation_elapsed{0};

// Malicious-secure SoftSpokenOT-4 is the default; IKNP remains selectable as a baseline.
// Only active refinement bins are transferred in compact mode.
static vector<uint64_t> run_ot_selected_masks(
    const vector<size_t>& bin_ids,
    const vector<uint64_t>& codewords,
    uint64_t seed,
    size_t active_slot_count,
    size_t full_slot_count,
    const string& requested_protocol
){
    constexpr size_t bits_per_word = 64;
    constexpr size_t max_ot_batch_size = 1U << 21;
    if(bin_ids.size() != codewords.size())
        throw invalid_argument("OT bin/codeword count mismatch");
    if(full_slot_count > numeric_limits<uint64_t>::max() / bits_per_word)
        throw overflow_error("full-grid OT count overflows uint64_t");

    vector<unsigned> ot_bit_positions;
    for(unsigned bit = 0; bit < bits_per_word; ++bit)
        if((seed >> bit) & 1ULL) ot_bit_positions.push_back(bit);
    const size_t ot_bits_per_word = ot_bit_positions.size();
    if(ot_bits_per_word && codewords.size() > numeric_limits<size_t>::max() / ot_bits_per_word)
        throw overflow_error("OT count overflows size_t");
    const size_t total_ots = codewords.size() * ot_bits_per_word;

    vector<uint64_t> selected_masks(codewords.size(), 0);
    g_ot_call_stats = {};
    g_ot_call_stats.protocol = (requested_protocol == "softspoken4" || requested_protocol == "auto") ? "libOTe-SoftSpokenOT-4-Malicious" : "libOTe-IKNP-SemiHonest";
    g_ot_call_stats.logical_ot_count = total_ots;
    g_ot_call_stats.full_grid_ot_count = uint64_t(full_slot_count) * ot_bits_per_word;
    g_ot_call_stats.active_slot_count = active_slot_count;
    if(requested_protocol != "auto" && requested_protocol != "iknp" &&
       requested_protocol != "softspoken4")
        throw invalid_argument("OT protocol must be auto, iknp, or softspoken4");
#if !defined(ENABLE_SOFTSPOKEN_OT)
    if(requested_protocol == "softspoken4" || requested_protocol == "auto")
        throw runtime_error("SoftSpokenOT is not enabled in libOTe; rebuild it with ENABLE_SOFTSPOKEN_OT=ON");
#endif
    if(total_ots == 0){
        for(size_t i = 0; i < codewords.size(); ++i)
            selected_masks[i] = derive_bin_mask(seed, bin_ids[i]) & ~seed;
        return selected_masks;
    }

    const unsigned int hw_threads = thread::hardware_concurrency();
    size_t worker_count = hw_threads > 1 ? min<size_t>(4, hw_threads - 1) : 1;
    if(const char* workers_env = getenv("PSI_OT_WORKERS")){
        char* end = nullptr;
        const unsigned long requested = strtoul(workers_env, &end, 10);
        if(workers_env[0] == '\0' || end == workers_env || *end != '\0' || requested < 1 || requested > 4)
            throw invalid_argument("PSI_OT_WORKERS must be an integer between 1 and 4");
        worker_count = static_cast<size_t>(requested);
    }
    const size_t actual_workers = min(worker_count, codewords.size());
    vector<size_t> slot_begin(actual_workers), slot_end(actual_workers);
    vector<size_t> batch_count(actual_workers), batch_size(actual_workers);
    uint64_t wire_ot_count = 0;
    for(size_t w = 0; w < actual_workers; ++w){
        slot_begin[w] = codewords.size() * w / actual_workers;
        slot_end[w] = codewords.size() * (w + 1) / actual_workers;
        const size_t worker_ots = (slot_end[w] - slot_begin[w]) * ot_bits_per_word;
        batch_count[w] = 1 + (worker_ots - 1) / max_ot_batch_size;
        const size_t nominal = 1 + (worker_ots - 1) / batch_count[w];
        const size_t alignment = (128 / gcd(size_t{128}, ot_bits_per_word)) * ot_bits_per_word;
        batch_size[w] = ((nominal + alignment - 1) / alignment) * alignment;
        if(batch_count[w] > (numeric_limits<uint64_t>::max() - wire_ot_count) / batch_size[w])
            throw overflow_error("wire OT count overflows uint64_t");
        wire_ot_count += uint64_t(batch_count[w]) * batch_size[w];
    }
    g_ot_call_stats.ot_count = wire_ot_count;

    IOService io_service;
    Session sender_session(io_service, "localhost:12120", SessionMode::Server);
    Session receiver_session(io_service, "localhost:12120", SessionMode::Client);
    vector<Channel> sender_channels;
    vector<Channel> receiver_channels;
    sender_channels.reserve(actual_workers);
    receiver_channels.reserve(actual_workers);
    for(size_t w = 0; w < actual_workers; ++w){
        sender_channels.push_back(sender_session.addChannel());
        receiver_channels.push_back(receiver_session.addChannel());
    }
    const auto ot_interaction_start = chrono::steady_clock::now();

    vector<exception_ptr> receiver_errors(actual_workers);
    vector<thread> receiver_threads;
    receiver_threads.reserve(actual_workers);
    for(size_t w = 0; w < actual_workers; ++w){
        receiver_threads.emplace_back([&, w](){
            try {
                const size_t slots = slot_end[w] - slot_begin[w];
                vector<uint64_t> direct_masks(slots);
                receiver_channels[w].recv(direct_masks.data(), direct_masks.size());
                // Seed-zero positions have identical OT messages, so their common value needs no OT.
                for(size_t i = 0; i < slots; ++i)
                    selected_masks[slot_begin[w] + i] = direct_masks[i];

                auto run_receiver = [&](auto& receiver){
                    PRNG prng(sysRandomSeed());
                    receiver.genBaseOts(prng, receiver_channels[w]);
                    const size_t worker_ots = slots * ot_bits_per_word;
                    BitVector choices(batch_size[w]);
                    AlignedUnVector<block> received(batch_size[w]);
                    BitVector masked_bits(batch_size[w] * 2);
                    for(size_t batch = 0; batch < batch_count[w]; ++batch){
                        const size_t offset = batch * batch_size[w];
                        const size_t count = min(batch_size[w], worker_ots - offset);
                        const size_t first_slot = offset / ot_bits_per_word;
                        const size_t actual_slots = count / ot_bits_per_word;
                        size_t i = 0;
                        for(size_t slot_local = 0; slot_local < actual_slots; ++slot_local){
                            const uint64_t codeword = codewords[slot_begin[w] + first_slot + slot_local];
                            for(size_t bit_index = 0; bit_index < ot_bits_per_word; ++bit_index){
                                const size_t bit = ot_bit_positions[bit_index];
                                choices[i++] = static_cast<bool>((codeword >> bit) & 1ULL);
                            }
                        }
                        for(; i < batch_size[w]; ++i) choices[i] = 0;
                        receiver.receive(choices, received, prng, receiver_channels[w]);
                        receiver_channels[w].recv(masked_bits);
                        i = 0;
                        for(size_t slot_local = 0; slot_local < actual_slots; ++slot_local){
                            uint64_t selected = 0;
                            for(size_t bit_index = 0; bit_index < ot_bits_per_word; ++bit_index){
                                const bool pad_bit = received[i].testc(OneBlock);
                                const bool output_bit = masked_bits[2 * i + static_cast<size_t>(choices[i])] ^ pad_bit;
                                if(output_bit) selected |= 1ULL << ot_bit_positions[bit_index];
                                ++i;
                            }
                            selected_masks[slot_begin[w] + first_slot + slot_local] |= selected;
                        }
                    }
                };
#if defined(ENABLE_SOFTSPOKEN_OT)
                if(requested_protocol == "softspoken4" || requested_protocol == "auto"){
                    SoftSpokenMalOtReceiver receiver(4);
                    run_receiver(receiver);
                } else
#endif
                {
                    IknpOtExtReceiver receiver;
                    run_receiver(receiver);
                }
            } catch(...){
                receiver_errors[w] = current_exception();
                receiver_channels[w].close();
            }
        });
    }

    vector<exception_ptr> sender_errors(actual_workers);
    vector<thread> sender_threads;
    sender_threads.reserve(actual_workers);
    for(size_t w = 0; w < actual_workers; ++w){
        sender_threads.emplace_back([&, w](){
            try {
                const size_t slots = slot_end[w] - slot_begin[w];
                vector<uint64_t> slot_masks(slots), direct_masks(slots);
                for(size_t i = 0; i < slots; ++i){
                    slot_masks[i] = derive_bin_mask(seed, bin_ids[slot_begin[w] + i]);
                    direct_masks[i] = slot_masks[i] & ~seed;
                }
                sender_channels[w].asyncSend(std::move(direct_masks));

                auto run_sender = [&](auto& sender){
                    PRNG prng(sysRandomSeed());
                    sender.genBaseOts(prng, sender_channels[w]);
                    const size_t worker_ots = slots * ot_bits_per_word;
                    AlignedUnVector<array<block, 2>> random_ot_pads(batch_size[w]);
                    for(size_t batch = 0; batch < batch_count[w]; ++batch){
                        const size_t offset = batch * batch_size[w];
                        const size_t count = min(batch_size[w], worker_ots - offset);
                        sender.send(random_ot_pads, prng, sender_channels[w]);
                        BitVector masked_bits(batch_size[w] * 2);
                        const size_t first_slot = offset / ot_bits_per_word;
                        const size_t actual_slots = count / ot_bits_per_word;
                        size_t i = 0;
                        for(size_t slot_local = 0; slot_local < actual_slots; ++slot_local){
                            const uint64_t mask = slot_masks[first_slot + slot_local];
                            const uint64_t alternate_mask = mask ^ seed;
                            for(size_t bit_index = 0; bit_index < ot_bits_per_word; ++bit_index){
                                const size_t bit = ot_bit_positions[bit_index];
                                const bool m0 = ((mask >> bit) & 1ULL) != 0;
                                const bool m1 = ((alternate_mask >> bit) & 1ULL) != 0;
                                masked_bits[2 * i] = m0 ^ random_ot_pads[i][0].testc(OneBlock);
                                masked_bits[2 * i + 1] = m1 ^ random_ot_pads[i][1].testc(OneBlock);
                                ++i;
                            }
                        }
                        for(; i < batch_size[w]; ++i){
                            masked_bits[2 * i] = random_ot_pads[i][0].testc(OneBlock);
                            masked_bits[2 * i + 1] = random_ot_pads[i][1].testc(OneBlock);
                        }
                        sender_channels[w].asyncSend(std::move(masked_bits));
                    }
                };
#if defined(ENABLE_SOFTSPOKEN_OT)
                if(requested_protocol == "softspoken4" || requested_protocol == "auto"){
                    SoftSpokenMalOtSender sender(4);
                    run_sender(sender);
                } else
#endif
                {
                    IknpOtExtSender sender;
                    run_sender(sender);
                }
            } catch(...){
                sender_errors[w] = current_exception();
                sender_channels[w].close();
            }
        });
    }
    for(auto& worker : sender_threads) worker.join();
    for(auto& worker : receiver_threads) worker.join();

    g_ot_call_stats.elapsed = chrono::duration_cast<chrono::nanoseconds>(
        chrono::steady_clock::now() - ot_interaction_start
    );
    for(const auto& error : sender_errors) if(error) rethrow_exception(error);
    for(const auto& error : receiver_errors) if(error) rethrow_exception(error);
    return selected_masks;
}
// ============================================================
// P1 执行 tuple-VOPRF：对整个 (u1,u2) 位置元组只做一次评估
// ============================================================
struct LeaderTupleVOPRF {
    uint64_t Delta;
    vector<uint64_t> b_shift;

    void setup(size_t n_total, uint64_t seed = 20260411ULL){
        mt19937_64 gen(seed);
        uniform_int_distribution<uint64_t> U64;
        do { Delta = U64(gen); } while(Delta == 0ULL);

        b_shift.resize(n_total);
        for(size_t i = 0; i < n_total; i++) b_shift[i] = U64(gen);
    }

    static inline uint64_t Hkap(uint64_t x){
        return H64(x);
    }

    uint64_t oprf_tuple(size_t i, uint64_t U0, uint64_t U1, int r, uint64_t packed_tuple) const {
        uint64_t A = Hkap(U0), B = Hkap(U1);
        uint64_t bi = b_shift[i];

        uint64_t V0 = bi + Delta * A;
        uint64_t V1 = bi + Delta * B;

        uint64_t a = (r == 0) ? A : B;
        uint64_t c = (r == 0) ? V0 : V1;

        uint64_t tuple_prime = Delta * packed_tuple;
        (void)a;
        (void)c;
        return tuple_prime;
    }
};

// ============================================================
// Merkle Tree
// ============================================================
struct ProofNode {
    uint64_t sibling_hash;
    bool sibling_is_left;
};

struct MerkleTree {
    vector<vector<uint64_t>> levels;

    void build(const vector<uint64_t>& leaves){
        levels.clear();
        if(leaves.empty()){
            levels.push_back({H64(0xDEADBEEFULL)});
            return;
        }
        levels.push_back(leaves);
        while(levels.back().size() > 1){
            const auto& cur = levels.back();
            vector<uint64_t> nxt;
            nxt.reserve((cur.size() + 1) / 2);
            for(size_t i = 0; i < cur.size(); i += 2){
                uint64_t L = cur[i];
                uint64_t R = (i + 1 < cur.size()) ? cur[i + 1] : cur[i];
                nxt.push_back(H64_pair(L, R));
            }
            levels.push_back(std::move(nxt));
        }
    }

    uint64_t root() const {
        return levels.empty() ? H64(0xDEADBEEFULL) : levels.back()[0];
    }

    vector<ProofNode> get_proof(size_t idx) const {
        vector<ProofNode> proof;
        if(levels.empty()) return proof;
        size_t pos = idx;
        for(size_t lv = 0; lv + 1 < levels.size(); ++lv){
            const auto& cur = levels[lv];
            size_t sib = (pos % 2 == 0 ? pos + 1 : pos - 1);
            bool sib_left = (pos % 2 == 1);
            uint64_t sib_hash = (sib < cur.size() ? cur[sib] : cur[pos]);
            proof.push_back({sib_hash, sib_left});
            pos >>= 1;
        }
        return proof;
    }

    static uint64_t verify(uint64_t leaf, const vector<ProofNode>& proof){
        uint64_t cur = leaf;
        for(const auto& pn : proof){
            cur = pn.sibling_is_left ? H64_pair(pn.sibling_hash, cur)
                                     : H64_pair(cur, pn.sibling_hash);
        }
        return cur;
    }
};

static inline uint64_t make_leaf_hash(uint64_t x, const UploadTuple& L, uint64_t blind_tuple){
    return H64_4(
        x,
        pack_u32_pair(L.u1, L.u2),
        blind_tuple,
        0x13579BDF2468ACE0ULL
    );
}

// ============================================================
// Row-block commitment
// ============================================================
static inline uint64_t make_row_digest(uint64_t row_root, uint32_t row_id){
    return H64_pair(row_root, H64_pair(row_root, (uint64_t)row_id));
}

struct RowOpening {
    uint32_t row_id;
    uint64_t row_root;
    vector<ProofNode> global_proof;
};

struct RowBlockCommitment {
    size_t n = 0;
    size_t row_size = 1;
    size_t num_rows = 1;

    vector<uint64_t> row_roots;
    vector<uint64_t> row_digests;
    MerkleTree global_tree;

    static uint64_t merkle_root_small(vector<uint64_t> cur){
        if(cur.empty()) return H64(0xDEADBEEFULL);
        while(cur.size() > 1){
            vector<uint64_t> nxt;
            nxt.reserve((cur.size() + 1) / 2);
            for(size_t i = 0; i < cur.size(); i += 2){
                uint64_t L = cur[i];
                uint64_t R = (i + 1 < cur.size()) ? cur[i + 1] : cur[i];
                nxt.push_back(H64_pair(L, R));
            }
            cur.swap(nxt);
        }
        return cur[0];
    }

    void build(const vector<uint64_t>& elem_leaves){
        n = elem_leaves.size();
        row_size = ceil_sqrt_size_t(max<size_t>(1, n));
        num_rows = (n + row_size - 1) / row_size;

        row_roots.assign(num_rows, 0);
        row_digests.assign(num_rows, 0);

        #pragma omp parallel for
        for(long long r = 0; r < (long long)num_rows; ++r){
            size_t l = (size_t)r * row_size;
            size_t rr = min(n, l + row_size);

            vector<uint64_t> row_leaves;
            row_leaves.reserve(rr - l);
            for(size_t j = l; j < rr; ++j) row_leaves.push_back(elem_leaves[j]);

            uint64_t root_i = merkle_root_small(std::move(row_leaves));
            row_roots[(size_t)r] = root_i;
            row_digests[(size_t)r] = make_row_digest(root_i, (uint32_t)r);
        }

        global_tree.build(row_digests);
    }

    uint64_t root() const {
        return global_tree.root();
    }

    RowOpening get_row_opening(uint32_t row_id) const {
        RowOpening op;
        op.row_id = row_id;
        op.row_root = row_roots[row_id];
        op.global_proof = global_tree.get_proof(row_id);
        return op;
    }

    static uint64_t verify_global_root(const RowOpening& op){
        uint64_t dig = make_row_digest(op.row_root, op.row_id);
        return MerkleTree::verify(dig, op.global_proof);
    }
};

struct TokenWithRow {
    uint64_t token;
    uint32_t row;
};

struct PartyData {
    string name;
    string path;

    vector<uint64_t> X;
    vector<UploadTuple> L;
    vector<uint64_t> B;
    vector<uint64_t> leaves;
    RowBlockCommitment RC;
    uint64_t Com = 0;

    vector<uint32_t> cand_indices;
    vector<uint64_t> X_tilde;
    vector<uint32_t> orig_tilde;
    vector<TokenWithRow> tokens;
};

struct SenderVerifyState {
    unordered_set<uint32_t> verified_rows;
    unordered_set<uint32_t> bad_rows;
    size_t verify_cnt = 0;
    size_t verify_fail_cnt = 0;
};

static void encode_sender_tokens(
    PartyData& P,
    const PublicParams& pp,
    uint64_t seed,
    size_t mR
){
    P.tokens.clear();
    P.tokens.resize(P.X_tilde.size());
    for(size_t i = 0; i < P.X_tilde.size(); ++i){
        const uint64_t x = P.X_tilde[i];
        const auto positions = refinement_positions(x, pp.h1, pp.h2, mR);
        const size_t u1 = positions.first;
        const size_t u2 = positions.second;
        const uint64_t masked = derive_bin_mask(seed, u1) ^ derive_bin_mask(seed, u2) ^ (x & seed);
        const uint64_t token = H64(masked);
        const uint32_t row = row_id_of(P.orig_tilde[i], P.RC.row_size);
        P.tokens[i] = TokenWithRow{token, row};
    }
}

static vector<uint64_t> encode_leader_slots_via_iknp_ot(
    const vector<uint64_t>& X1,
    const PublicParams& pp,
    uint64_t seed,
    size_t mR,
    bool compact_active_bins,
    const string& ot_protocol,
    vector<pair<size_t, size_t>>& positions_by_item,
    vector<size_t>& occupied_bins
){
    mt19937_64 rng(seed ^ 0x4c45414445525f44ULL);
    const auto slot_solve_start = chrono::steady_clock::now();
    vector<uint64_t> D = solve_leader_slots(
        X1, pp.h1, pp.h2, mR, rng, compact_active_bins, positions_by_item, occupied_bins
    );
    g_paxos_slot_solve_elapsed = chrono::steady_clock::now() - slot_solve_start;
    const auto active_bins_start = chrono::steady_clock::now();
    vector<size_t> bin_ids;
    if(compact_active_bins) bin_ids = occupied_bins;
    else {
        bin_ids.reserve(mR);
        bin_ids.resize(mR);
        iota(bin_ids.begin(), bin_ids.end(), size_t{0});
    }
    vector<uint64_t> selected_codewords;
    selected_codewords.reserve(bin_ids.size());
    for(size_t bin : bin_ids) selected_codewords.push_back(D[bin]);
    const size_t active_slot_count = bin_ids.size();
    g_p1_active_bins_elapsed = chrono::steady_clock::now() - active_bins_start;
    const auto ot_envelope_start = chrono::steady_clock::now();
    const vector<uint64_t> selected_masks = run_ot_selected_masks(
        bin_ids, selected_codewords, seed, active_slot_count, mR, ot_protocol
    );
    const auto ot_envelope_elapsed = chrono::steady_clock::now() - ot_envelope_start;
    g_p1_ot_envelope_elapsed = ot_envelope_elapsed - g_ot_call_stats.elapsed;

    const auto mask_expand_start = chrono::steady_clock::now();
    vector<uint64_t> T1 = std::move(D);
    for(size_t i = 0; i < bin_ids.size(); ++i) T1[bin_ids[i]] = selected_masks[i];
    g_p1_mask_expand_elapsed = chrono::steady_clock::now() - mask_expand_start;
    return T1;
}

int main(int argc, char** argv){
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    // ========================================================
    // 配置区：修改这里即可切换参与方数量。
    // P1 是 leader，P2...Pl 是 senders。
    // 文件命名可以按你的实际数据集改。
    // ========================================================
    size_t max_elements = 67108864;
    double alpha = 0.15;
    double p_false = 0.01;
    bool compact_active_bins = true;
    string ot_protocol = "softspoken4";

    vector<string> input_files = {
        "./EOOPSI_data/2^26_0.15_Alice.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        // "./EOOPSI_data/2^26_0.25_Bob.txt",
        "./EOOPSI_data/2^26_0.15_Bob.txt",
        "./EOOPSI_data/2^26_0.15_Bob.txt",
        "./EOOPSI_data/2^26_0.15_Bob.txt",
        "./EOOPSI_data/2^26_0.15_Bob.txt"
    };

    int argi = 1;
    while(argi < argc && string(argv[argi]).rfind("--", 0) == 0){
        const string option = argv[argi++];
        if(argi >= argc){
            cerr << "Missing value for " << option << "\n";
            return 1;
        }
        const string value = argv[argi++];
        if(option == "--max-elements") max_elements = static_cast<size_t>(stoull(value));
        else if(option == "--alpha") alpha = stod(value);
        else if(option == "--false-positive") p_false = stod(value);
        else if(option == "--ot-mode"){
            if(value == "active") compact_active_bins = true;
            else if(value == "full") compact_active_bins = false;
            else {
                cerr << "--ot-mode must be active or full\n";
                return 1;
            }
        }
        else if(option == "--ot-protocol"){
            if(value == "auto" || value == "iknp" || value == "softspoken4") ot_protocol = value;
            else {
                cerr << "--ot-protocol must be auto, iknp, or softspoken4\n";
                return 1;
            }
        }
        else {
            cerr << "Unknown option: " << option << "\n";
            return 1;
        }
    }
    if(alpha < 0.0 || alpha > 1.0){
        cerr << "alpha must be in [0,1]\n";
        return 1;
    }
    if(!(p_false > 0.0 && p_false < 1.0)){
        cerr << "false-positive rate must be in (0,1)\n";
        return 1;
    }
    if(argi < argc){
        input_files.assign(argv + argi, argv + argc);
    }

    const int l = (int)input_files.size();
    if(l < 2){
        cerr << "Need at least two parties.\n";
        return 1;
    }

    vector<PartyData> parties(l);
    for(int pid = 0; pid < l; ++pid){
        parties[pid].name = "P" + to_string(pid + 1);
        parties[pid].path = input_files[pid];
    }

    // ---------- 读取数据 ----------

    for(int pid = 0; pid < l; ++pid){
        if(!load_lines(parties[pid].path, max_elements, parties[pid].X)){
            cerr << "open " << parties[pid].name << " failed: " << parties[pid].path << "\n";
            return 1;
        }
    }


    cout << "Loaded " << l << " parties\n";
    for(int pid = 0; pid < l; ++pid){
        cout << "  " << parties[pid].name << " size=" << parties[pid].X.size()
             << ", file=" << parties[pid].path << "\n";
    }

    // ---------- Step 1. 初始化 ----------
    using BenchClock = chrono::steady_clock;
    const auto step1_start = BenchClock::now();
    double t_step1_ms = 0.0;
    double t_step2_ms = 0.0;
    double t_step2_commit_ms = 0.0;
    double t_step3_ms = 0.0;
    double t_step3_keygen_ms = 0.0;
    double t_step5_ms = 0.0;
    double t_phase2_match_verify_ms = 0.0;

    PublicParams pp;
    pp.lambda = 40;
    pp.kappa = 128;
    pp.P = 0xffffffff00000001ULL;
    pp.p_false = p_false;

    size_t n_max = 0;
    size_t n_min = SIZE_MAX;
    double sum_n = 0.0;
    for(const auto& p : parties){
        n_max = max(n_max, p.X.size());
        n_min = min(n_min, p.X.size());
        sum_n += (double)p.X.size();
    }

    const size_t mF = calc_mi(parties[0].X.size(), pp.p_false);

    mt19937_64 gen(1234567);
    auto rndP = [&](){
        uniform_int_distribution<uint64_t> d(1, pp.P - 2);
        return d(gen);
    };

    pp.h1 = LinearHash{ rndP(), rndP(), pp.P, mF };
    pp.h1.set_modulus(mF);
    pp.h2 = LinearHash{ rndP(), rndP(), pp.P, mF };
    pp.h2.set_modulus(mF);


    double lambda_bits = double(pp.lambda);
    double kappa_bits = double(pp.kappa);
    (void)kappa_bits;

    double bJ = ceil_log2_double((double)max<size_t>(1, n_max));
    double Nc_per_party = alpha * (double)n_max + pp.p_false * (1.0 - alpha) * (double)n_max;
    t_step1_ms = chrono::duration<double, milli>(BenchClock::now() - step1_start).count();

    const auto step2_start = BenchClock::now();
    // ---------- Step 2. 本地映射 ----------

    for(int pid = 0; pid < l; ++pid){
        size_t n = parties[pid].X.size();
        parties[pid].L.resize(n);

        #pragma omp parallel for
        for(long long i = 0; i < (long long)n; i++){
            uint64_t u1 = pp.h1(parties[pid].X[i]);
            uint64_t u2 = pp.h2(parties[pid].X[i]);
            parties[pid].L[i] = UploadTuple{ (uint32_t)u1, (uint32_t)u2 };
        }
    }


    // ---------- Step 2'. P1 执行 tuple-VOPRF ----------

    LeaderTupleVOPRF voprf;
    voprf.setup(n_max);

    std::uniform_int_distribution<int> bit01(0, 1);

    for(int pid = 0; pid < l; ++pid){
        size_t n = parties[pid].X.size();
        parties[pid].B.resize(n);

        #pragma omp parallel
        {
            mt19937_64 thr_gen(12345 + 1009 * pid + omp_get_thread_num());
            uniform_int_distribution<uint64_t> U64;

            #pragma omp for nowait
            for(long long i = 0; i < (long long)n; i++){
                uint64_t U0 = U64(thr_gen), U1 = U64(thr_gen);
                int r = bit01(thr_gen);
                uint64_t packed = pack_u32_pair(parties[pid].L[i].u1, parties[pid].L[i].u2);
                parties[pid].B[i] = voprf.oprf_tuple((size_t)i, U0, U1, r, packed);
            }
        }
    }


    t_step2_ms = chrono::duration<double, milli>(BenchClock::now() - step2_start).count();
    const auto step2_commit_start = BenchClock::now();

    // ---------- Step 2''. 每个参与方构造行分块承诺 ----------

    for(int pid = 0; pid < l; ++pid){
        size_t n = parties[pid].X.size();
        parties[pid].leaves.resize(n);

        #pragma omp parallel for
        for(long long i = 0; i < (long long)n; i++){
            parties[pid].leaves[i] = make_leaf_hash(
                parties[pid].X[i],
                parties[pid].L[i],
                parties[pid].B[i]
            );
        }

        parties[pid].RC.build(parties[pid].leaves);
        parties[pid].Com = parties[pid].RC.root();
    }


    t_step2_commit_ms = chrono::duration<double, milli>(BenchClock::now() - step2_commit_start).count();

    // ---------- 理论通信开销：Phase I ----------
    double bytes_plain_tuple_upload = sum_n * 2.0 * sizeof(uint32_t);

    // leader 本地执行 P1 的 VOPRF；P2...Pl 与 P1 交互。
    // 原型口径：每个 sender 元素 5 个 uint64_t。
    double bytes_voprf_senders_to_leader = 0.0;
    for(int pid = 1; pid < l; ++pid){
        bytes_voprf_senders_to_leader += double(parties[pid].X.size()) * 5.0 * sizeof(uint64_t);
    }

    // 所有参与方向服务器上传 blinded tuple。
    double bytes_upload_blinded = sum_n * sizeof(uint64_t);

    // 每个参与方公开一个 global commitment root。
    double bytes_commit = double(l) * lambda_bits / 8.0;

    // 服务器返回每个参与方的候选索引集合 J_i。
    double bytes_return_J = double(l) * Nc_per_party * bJ / 8.0;

    double bytes_phase1_total =
        bytes_voprf_senders_to_leader +
        bytes_upload_blinded +
        bytes_commit +
        bytes_return_J;

    // ==================== 服务器侧多方预筛 ====================
    const auto step3_start = BenchClock::now();

    unordered_set<uint64_t> common_tokens;
    common_tokens.reserve(parties[0].B.size() * 1.3);
    for(uint64_t b : parties[0].B) common_tokens.insert(b);

    for(int pid = 1; pid < l; ++pid){
        unordered_set<uint64_t> cur;
        cur.reserve(parties[pid].B.size() * 1.3);
        for(uint64_t b : parties[pid].B) cur.insert(b);

        for(auto it = common_tokens.begin(); it != common_tokens.end(); ){
            if(cur.find(*it) == cur.end()) it = common_tokens.erase(it);
            else ++it;
        }
    }

    for(int pid = 0; pid < l; ++pid){
        parties[pid].cand_indices.clear();
        parties[pid].cand_indices.reserve(parties[pid].X.size());

        for(uint32_t i = 0; i < parties[pid].B.size(); ++i){
            if(common_tokens.find(parties[pid].B[i]) != common_tokens.end()){
                parties[pid].cand_indices.push_back(i);
            }
        }
    }


    t_step3_ms = chrono::duration<double, milli>(BenchClock::now() - step3_start).count();

    // ---------- Step 5. 本地后处理 ----------
    const auto step5_start = BenchClock::now();

    for(int pid = 0; pid < l; ++pid){
        auto& P = parties[pid];
        P.X_tilde.clear();
        P.orig_tilde.clear();
        P.X_tilde.reserve(P.cand_indices.size());
        P.orig_tilde.reserve(P.cand_indices.size());

        for(uint32_t idx : P.cand_indices){
            P.X_tilde.push_back(P.X[idx]);
            P.orig_tilde.push_back(idx);
        }
    }


    t_step5_ms = chrono::duration<double, milli>(BenchClock::now() - step5_start).count();

    // ==================== Phase II：动态 m_R、OT 掩码和 MLE 标签 ====================
    // The benchmark runs all roles in one process. In the protocol, S sends s
    // only to P2...Pl and broadcasts m_R computed from |J_1|.
    const auto step3_keygen_start = BenchClock::now();
    mt19937_64 seed_gen(20251019);
    const uint64_t global_s = seed_gen();
    const size_t mR = calc_mi(max<size_t>(1, parties[0].cand_indices.size()), pp.p_false);
    pp.h1.set_modulus(mR);
    pp.h2.set_modulus(mR);
    t_step3_keygen_ms = chrono::duration<double, milli>(BenchClock::now() - step3_keygen_start).count();

    // All participants start Phase II encoding together. Bob-side local encoding
    // overlaps P1's slot solving and OT, so the phase time is the slower side.
    vector<chrono::nanoseconds> bob_encode_elapsed(l - 1);
    atomic<size_t> ready_bobs{0};
    atomic<bool> start_bob_encoding{false};
    vector<exception_ptr> bob_encode_errors(l - 1);
    vector<thread> bob_encode_threads;
    bob_encode_threads.reserve(l - 1);
    for(int pid = 1; pid < l; ++pid){
        bob_encode_threads.emplace_back([&, pid](){
            ready_bobs.fetch_add(1, memory_order_release);
            while(!start_bob_encoding.load(memory_order_acquire)) this_thread::yield();
            const auto bob_encode_start = BenchClock::now();
            try { encode_sender_tokens(parties[pid], pp, global_s, mR); }
            catch(...) { bob_encode_errors[pid - 1] = current_exception(); }
            bob_encode_elapsed[pid - 1] = chrono::duration_cast<chrono::nanoseconds>(
                BenchClock::now() - bob_encode_start
            );
        });
    }
    while(ready_bobs.load(memory_order_acquire) != static_cast<size_t>(l - 1)) this_thread::yield();
    start_bob_encoding.store(true, memory_order_release);

    // P1 receives each selected slot mask through libOTe OT extension, then forms tags
    // H(T_1[u1] xor T_1[u2]) exactly as in the revised construction.
    const auto alice_encode_start = BenchClock::now();
    vector<pair<size_t, size_t>> leader_positions;
    vector<size_t> leader_active_bins;
    const vector<uint64_t> T1 = encode_leader_slots_via_iknp_ot(
        parties[0].X_tilde, pp, global_s, mR, compact_active_bins, ot_protocol,
        leader_positions, leader_active_bins
    );
    auto& leader = parties[0];
    leader.tokens.resize(leader.X_tilde.size());
    const auto p1_tag_generation_start = BenchClock::now();
    for(size_t i = 0; i < leader.X_tilde.size(); ++i){
        const auto& positions = leader_positions[i];
        const size_t u1 = positions.first;
        const size_t u2 = positions.second;
        const uint32_t row = row_id_of(leader.orig_tilde[i], leader.RC.row_size);
        leader.tokens[i] = TokenWithRow{H64(T1[u1] ^ T1[u2]), row};
    }
    g_p1_tag_generation_elapsed = BenchClock::now() - p1_tag_generation_start;
    const auto alice_encode_elapsed = chrono::duration_cast<chrono::nanoseconds>(
        chrono::steady_clock::now() - alice_encode_start
    );
    for(auto& worker : bob_encode_threads) worker.join();
    for(const auto& error : bob_encode_errors) if(error) rethrow_exception(error);
    const auto max_bob_encode_elapsed = *max_element(bob_encode_elapsed.begin(), bob_encode_elapsed.end());
    const auto refine_encode_critical_path = max(alice_encode_elapsed, max_bob_encode_elapsed);

    // ---------- Phase II 理论通信开销 ----------
    double bytes_T_old = 0.0;
    double bytes_proofs_old = 0.0;
    double bytes_T_new = 0.0;
    double bytes_return_rows_theory = 0.0;
    double bytes_row_openings_theory = 0.0;

    for(int pid = 1; pid < l; ++pid){
        double num_rows = double(max<size_t>(1, parties[pid].RC.num_rows));
        double bR = ceil_log2_double(num_rows);
        double global_path_bits_per_row = lambda_bits * ceil_log2_double(num_rows);
        double row_opening_bits = lambda_bits + global_path_bits_per_row;

        double Nc_i = alpha * double(parties[pid].X.size())
                    + pp.p_false * (1.0 - alpha) * double(parties[pid].X.size());

        double expected_intersection_i = alpha * double(parties[pid].X.size());
        double expected_open_rows_i = expected_occupied_rows(expected_intersection_i, num_rows);

        bytes_T_old += Nc_i * lambda_bits / 8.0;
        bytes_proofs_old += Nc_i * lambda_bits * bJ / 8.0;

        bytes_T_new += Nc_i * (lambda_bits + bR) / 8.0;
        bytes_return_rows_theory += expected_open_rows_i * bR / 8.0;
        bytes_row_openings_theory += expected_open_rows_i * row_opening_bits / 8.0;
    }

    double bytes_phase2_old_total = bytes_T_old + bytes_proofs_old;
    double bytes_phase2_total = bytes_T_new + bytes_return_rows_theory + bytes_row_openings_theory;
    double bytes_total_comm = bytes_phase1_total + bytes_phase2_total;

    // ---------- Phase II：leader 精确求交 + 对每个 sender 按行验证 ----------
    const auto phase2_match_verify_start = BenchClock::now();

    vector<unordered_map<uint64_t, vector<uint32_t>>> token_maps(l);
    for(int pid = 1; pid < l; ++pid){
        token_maps[pid].reserve(parties[pid].tokens.size() * 1.3);
        for(uint32_t j = 0; j < parties[pid].tokens.size(); ++j){
            token_maps[pid][parties[pid].tokens[j].token].push_back(j);
        }
    }

    vector<SenderVerifyState> verify_states(l);
    for(int pid = 1; pid < l; ++pid){
        verify_states[pid].verified_rows.reserve(1024);
        verify_states[pid].bad_rows.reserve(1024);
    }

    vector<uint64_t> Intersection;
    Intersection.reserve(parties[0].tokens.size());

    for(uint32_t i = 0; i < parties[0].tokens.size(); ++i){
        uint64_t tok = parties[0].tokens[i].token;
        bool ok_all = true;
        vector<pair<int, uint32_t>> chosen;
        chosen.reserve(l - 1);

        for(int pid = 1; pid < l; ++pid){
            auto it = token_maps[pid].find(tok);
            if(it == token_maps[pid].end() || it->second.empty()){
                ok_all = false;
                break;
            }

            auto& cand_list = it->second;
            bool ok_this_sender = false;

            while(!cand_list.empty()){
                uint32_t pos = cand_list.back();
                cand_list.pop_back();

                uint32_t row = parties[pid].tokens[pos].row;
                auto& VS = verify_states[pid];

                if(VS.bad_rows.find(row) != VS.bad_rows.end()){
                    continue;
                }

                if(VS.verified_rows.find(row) == VS.verified_rows.end()){
                    RowOpening op = parties[pid].RC.get_row_opening(row);
                    uint64_t root = RowBlockCommitment::verify_global_root(op);
                    VS.verify_cnt++;

                    if(root == parties[pid].Com){
                        VS.verified_rows.insert(row);
                    } else {
                        VS.bad_rows.insert(row);
                        VS.verify_fail_cnt++;
                        continue;
                    }
                }

                chosen.emplace_back(pid, pos);
                ok_this_sender = true;
                break;
            }

            if(cand_list.empty()) token_maps[pid].erase(it);

            if(!ok_this_sender){
                ok_all = false;
                break;
            }
        }

        if(ok_all){
            Intersection.push_back(tok);
        }
    }


    t_phase2_match_verify_ms = chrono::duration<double, milli>(BenchClock::now() - phase2_match_verify_start).count();

    size_t actual_open_rows = 0;
    size_t verify_cnt_total = 0;
    size_t verify_fail_cnt_total = 0;
    double bytes_return_rows_actual = 0.0;
    double bytes_row_openings_actual = 0.0;

    for(int pid = 1; pid < l; ++pid){
        size_t opened = verify_states[pid].verified_rows.size() + verify_states[pid].bad_rows.size();
        actual_open_rows += opened;
        verify_cnt_total += verify_states[pid].verify_cnt;
        verify_fail_cnt_total += verify_states[pid].verify_fail_cnt;

        double num_rows = double(max<size_t>(1, parties[pid].RC.num_rows));
        double bR = ceil_log2_double(num_rows);
        double global_path_bits_per_row = lambda_bits * ceil_log2_double(num_rows);
        double row_opening_bits = lambda_bits + global_path_bits_per_row;

        bytes_return_rows_actual += double(opened) * bR / 8.0;
        bytes_row_openings_actual += double(opened) * row_opening_bits / 8.0;
    }

    double bytes_phase2_actual_total = bytes_T_new + bytes_return_rows_actual + bytes_row_openings_actual;

    // ---------- 精确交集大小检查：多重集合口径的近似检查 ----------

    unordered_multiset<uint64_t> exact_common;
    exact_common.reserve(parties[0].X.size() * 2);
    for(uint64_t v : parties[0].X) exact_common.insert(v);

    for(int pid = 1; pid < l; ++pid){
        unordered_multiset<uint64_t> cur;
        cur.reserve(parties[pid].X.size() * 2);
        for(uint64_t v : parties[pid].X) cur.insert(v);

        unordered_multiset<uint64_t> nxt;
        nxt.reserve(min(exact_common.size(), cur.size()) * 2);

        // for(auto it = exact_common.begin(); it != exact_common.end(); ){
        //     uint64_t v = *it;
        //     size_t c1 = exact_common.count(v);
        //     size_t c2 = cur.count(v);
        //     size_t c = min(c1, c2);
        //     for(size_t k = 0; k < c; ++k) nxt.insert(v);
        //     it = exact_common.upper_bound(v);
        // }
        unordered_set<uint64_t> visited;
visited.reserve(exact_common.size() * 2);

for(auto it = exact_common.begin(); it != exact_common.end(); ++it){
    uint64_t v = *it;

    if(visited.find(v) != visited.end()) {
        continue;
    }

    visited.insert(v);

    size_t c1 = exact_common.count(v);
    size_t c2 = cur.count(v);
    size_t c = min(c1, c2);

    for(size_t k = 0; k < c; ++k) {
        nxt.insert(v);
    }
}

        exact_common.swap(nxt);
    }

    size_t exact_intersection_size = exact_common.size();

    // ==================== 报表 ====================
    auto MB = [](double bytes){
        return bytes / 1024.0 / 1024.0;
    };

    cout << fixed << setprecision(3);

    cout << "\n================ PF-MPSI (Row-Block Commitment Verification) ================\n";
    cout << "parties=" << l
         << ", n1=" << parties[0].X.size()
         << ", n2=" << (l > 1 ? parties[1].X.size() : 0)
         << ", m=" << mF
         << ", p_false=" << pp.p_false
         << ", alpha=" << alpha << "\n";
    cout << "lambda=" << lambda_bits << " bits, kappa=" << pp.kappa << " bits\n";
    for(int pid = 0; pid < l; ++pid){
        cout << "Com" << (pid + 1) << "=" << parties[pid].Com << "\n";
    }
    for(int pid = 0; pid < l; ++pid){
        cout << parties[pid].name << " row_size=" << parties[pid].RC.row_size
             << ", num_rows=" << parties[pid].RC.num_rows
             << ", row_id_bits=" << ceil_log2_double((double)max<size_t>(1, parties[pid].RC.num_rows)) << "\n";
    }

    const double phase1_runtime_ms = t_step1_ms + t_step2_ms + t_step2_commit_ms
                                   + t_step3_ms + t_step3_keygen_ms + t_step5_ms;
    cout << "\n==== Phase I ====\n";
    cout << "Step1 Setup: " << t_step1_ms << " ms\n";
    cout << "Step2 Map+Tuple-VOPRF: " << t_step2_ms << " ms\n";
    cout << "Step2'' Row-block commitment: " << t_step2_commit_ms << " ms\n";
    cout << "Step3 Pre-screen (S): " << t_step3_ms << " ms\n";
    cout << "Step3' KeyGen (S): " << t_step3_keygen_ms << " ms\n";
    cout << "Step4 Post-process: " << t_step5_ms << " ms\n";
    cout << "Phase I runtime: " << phase1_runtime_ms << " ms\n";

    cout << "\n==== Phase II ====\n";
    cout << "P1 encode tokens T': "
         << chrono::duration<double, milli>(alice_encode_elapsed).count() << " ms\n";
    for(int pid = 1; pid < l; ++pid){
        cout << "P" << (pid + 1) << " encode tokens T : "
             << chrono::duration<double, milli>(bob_encode_elapsed[pid - 1]).count() << " ms\n";
    }
    cout << "P1 extract I + verify: " << t_phase2_match_verify_ms << " ms\n";
    cout << "OT interaction time: "
         << chrono::duration<double, milli>(g_ot_call_stats.elapsed).count() << " ms\n";
    // cout << "\n[Phase I communication]\n";
    // cout << "baseline upload plain tuples : " << MB(bytes_plain_tuple_upload) << " MB\n";
    // cout << "comm(VOPRF,P2..Pl<->P1)      : " << MB(bytes_voprf_senders_to_leader) << " MB\n";
    // cout << "upload blinded tuples to S   : " << MB(bytes_upload_blinded) << " MB\n";
    // cout << "comm(Com_i)                  : " << MB(bytes_commit) << " MB\n";
    // cout << "return J_i                   : " << MB(bytes_return_J) << " MB\n";
    // cout << "Phase I communication        : " << MB(bytes_phase1_total) << " MB\n";

    // cout << "\n[Candidate sizes after pre-screen]\n";
    // cout << "common blinded-token count   : " << common_tokens.size() << "\n";
    // for(int pid = 0; pid < l; ++pid){
    //     cout << parties[pid].name << " |X~| = " << parties[pid].X_tilde.size() << "\n";
    // }

    // cout << "\n[Phase II communication]\n";
    // cout << "[old] upload T_i             : " << MB(bytes_T_old) << " MB\n";
    // cout << "[old] per-item Merkle proofs : " << MB(bytes_proofs_old) << " MB\n";
    // cout << "[old] Phase II communication : " << MB(bytes_phase2_old_total) << " MB\n";
    // cout << "upload (T_i,row_id)          : " << MB(bytes_T_new) << " MB\n";
    // cout << "return matched rows [theory] : " << MB(bytes_return_rows_theory) << " MB\n";
    // cout << "row openings [theory]        : " << MB(bytes_row_openings_theory) << " MB\n";
    // cout << "Phase II comm [theory]       : " << MB(bytes_phase2_total) << " MB\n";
    // cout << "return matched rows [actual] : " << MB(bytes_return_rows_actual) << " MB\n";
    // cout << "row openings [actual]        : " << MB(bytes_row_openings_actual) << " MB\n";
    // cout << "Phase II comm [actual]       : " << MB(bytes_phase2_actual_total) << " MB\n";
    // cout << "saving vs old [theory]       : "
    //      << (bytes_phase2_old_total / max(1.0, bytes_phase2_total)) << "x\n";

    // cout << "\n==== VERIFICATION ====\n";
    // cout << "Opened/verified rows total   : " << verify_cnt_total << "\n";
    // cout << "Actual unique opened rows    : " << actual_open_rows << "\n";
    // cout << "Verification failures        : " << verify_fail_cnt_total << "\n";
    // for(int pid = 1; pid < l; ++pid){
    //     cout << parties[pid].name
    //          << " verified_rows=" << verify_states[pid].verified_rows.size()
    //          << ", bad_rows=" << verify_states[pid].bad_rows.size()
    //          << ", verify_cnt=" << verify_states[pid].verify_cnt
    //          << "\n";
    // }

    // cout << "\n==== TOTAL ====\n";
    // cout << "Total runtime without exact-check : "
    //      << (t_step1 + t_step2_map + t_step2_oprf + t_step2_commit + t_step3 + t_step4 + t_step5
    //          + t_phase2_encode + t_phase2_match_verify)
    //      << " ms\n";
    // cout << "Total communication [theory]      : " << MB(bytes_total_comm) << " MB\n";

    // cout << "\n==== RESULTS ====\n";
    // cout << "PF-MPSI intersection size token-level : " << Intersection.size() << "\n";
    // cout << "Exact intersection size              : " << exact_intersection_size << "\n";
    // cout << "Exact-check time                     : " << t_exact << " ms\n";

    if(Intersection.size() != exact_intersection_size){
        cout << "\n[WARN] Result size differs from exact intersection size.\n";
        cout << "Possible reasons:\n";
        cout << "  (1) pre-screen false positives remain;\n";
        cout << "  (2) token collision / simplified prototype implementation;\n";
        cout << "  (3) duplicated elements and token-level matching differ from set-level semantics;\n";
        cout << "  (4) this is a simplified multi-party prototype for runtime/communication estimation.\n";
    } else {
        cout << "\n[OK] Result size matches exact intersection size.\n";
    }

    return 0;
}
