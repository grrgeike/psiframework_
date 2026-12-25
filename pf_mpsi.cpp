#include <bits/stdc++.h>
#include <omp.h>
#include "ObliviousDictionary.h"
using namespace std;

// =============== 小工具（计时与哈希） ===============
struct TTimer {
    chrono::high_resolution_clock::time_point s;
    void tic(){ s = chrono::high_resolution_clock::now(); }
    long toc_ms() const {
        auto e = chrono::high_resolution_clock::now();
        return chrono::duration_cast<chrono::milliseconds>(e - s).count();
    }
};

// 64-bit splitmix 哈希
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
    return H64(a ^ (b + 0x9e3779b97f4a7c15ULL + (a<<6) + (a>>2)));
}

static inline uint64_t H64_4(uint64_t a, uint64_t b, uint64_t c, uint64_t d){
    return H64_pair(H64_pair(a,b), H64_pair(c,d));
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

// =============== 线性哈希族 h_j(x) ===============
struct LinearHash {
    uint64_t a, b, P, m;
    inline uint64_t operator()(uint64_t x) const {
        __uint128_t t = (__uint128_t)a * x + b;
        uint64_t modP = (uint64_t)(t % P);
        return modP % m;
    }
};

// =============== 协议参数与密钥 ===============
struct PublicParams {
    uint64_t lambda, kappa, P;
    LinearHash h1, h2;
    double p_false;
};

struct KeyPairPerBin {
    uint64_t s;
    uint64_t a_b;
};

struct KeySet {
    vector<KeyPairPerBin> K;
};

// =============== I/O：读取数据（每行一个字符串→哈希到64bit） ===============
static bool load_lines(const string& path, size_t Nmax, vector<uint64_t>& out){
    ifstream fin(path);
    if(!fin.is_open()) return false;

    string line; 
    size_t cnt = 0;
    out.clear(); 
    out.reserve(Nmax);

    while(cnt < Nmax && getline(fin, line)){
        if(line.empty()) continue;
        uint64_t x = H64_pair(0xABCDEFu, std::hash<string>{}(line));
        out.push_back(x);
        cnt++;
    }
    return true;
}

// =============== BF 大小（通用公式） ===============
static size_t calc_mi(size_t ni, double p){
    double m = - double(ni) * log(p) / (log(2.0)*log(2.0));
    return size_t(max(1.0, floor(m)));
}

struct UploadTuple { 
    uint32_t u1, u2; 
};

// =============== PILE（D=Id）的最小实例 ===============
inline uint64_t encode_x(uint64_t x){ 
    return x; 
}

inline uint64_t PILE_eval(uint64_t s, uint64_t a_b, uint64_t z){
    return H64(a_b ^ (encode_x(z) & s));
}

// ============================================================
// 单服务器场景下由 P1 执行 tuple-VOPRF
// 对整个 (u1,u2) 位置元组只做一次评估
// ============================================================
struct LeaderTupleVOPRF {
    uint64_t Delta;
    vector<uint64_t> b_shift;

    void setup(size_t n_total, uint64_t seed = 20260411ULL){
        mt19937_64 gen(seed);
        uniform_int_distribution<uint64_t> U64;
        do { Delta = U64(gen); } while(Delta == 0ULL);

        b_shift.resize(n_total);
        for(size_t i = 0; i < n_total; i++) {
            b_shift[i] = U64(gen);
        }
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
//
// 将 n 个元素按 row_size≈sqrt(n) 重排为 num_rows × row_size。
// 每一行先形成一个 row_root_i。
// 再计算：dig_i = H(row_root_i || H(row_root_i || i))。
// 最后对所有 dig_i 构造全局 Merkle root，作为最终承诺 Com_i。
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

            for(size_t j = l; j < rr; ++j) {
                row_leaves.push_back(elem_leaves[j]);
            }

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


// ============================================================
// OKVS / PaXoS backend adapter
// ============================================================
static inline uint64_t okvs_token_value(uint64_t x) {
    return H64_pair(0x4F4B56535F544F4BULL, x);
}

static inline void put_u64_le(vector<byte>& buf, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) buf[off + i] = static_cast<byte>((v >> (8 * i)) & 0xff);
}

static inline uint64_t get_u64_le(const vector<byte>& buf, size_t off = 0) {
    uint64_t v = 0;
    size_t lim = min<size_t>(8, buf.size() - off);
    for (size_t i = 0; i < lim; ++i) v |= (uint64_t(buf[off + i]) << (8 * i));
    return v;
}

static inline vector<byte> make_okvs_values(const vector<uint64_t>& keys, int fieldSizeBytes) {
    vector<byte> values(keys.size() * (size_t)fieldSizeBytes, 0);
    for (size_t i = 0; i < keys.size(); ++i) {
        uint64_t tau = okvs_token_value(keys[i]);
        put_u64_le(values, i * (size_t)fieldSizeBytes, tau);
        if (fieldSizeBytes > 8) {
            uint64_t tau2 = H64_pair(0x4F4B56535F544F4BULL ^ 0x01ULL, keys[i]);
            for (int j = 8; j < fieldSizeBytes && j < 16; ++j) {
                values[i * (size_t)fieldSizeBytes + j] = static_cast<byte>((tau2 >> (8 * (j - 8))) & 0xff);
            }
        }
    }
    return values;
}



int main(){
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    // ---------- 读取数据 ----------
    const string ALICE_FILE = "./EOOPSI_data/2^20_0.25_Alice.txt";
    const string BOB_FILE   = "./EOOPSI_data/2^20_0.25_Bob.txt";
    const size_t NUME = 1048576;

    vector<uint64_t> X1, X2;

    if(!load_lines(ALICE_FILE, NUME, X1)){ 
        cerr << "open Alice failed\n"; 
        return 1; 
    }

    if(!load_lines(BOB_FILE, NUME, X2)){ 
        cerr << "open Bob failed\n"; 
        return 1; 
    }

    const size_t n1 = X1.size(), n2 = X2.size();

    cout << "Loaded Alice=" << n1 << ", Bob=" << n2 << "\n";

    // ---------- Step 1. 初始化 ----------
    TTimer tim;
    tim.tic();

    PublicParams pp;
    pp.lambda = 40;
    pp.kappa  = 128;
    pp.P      = 0xffffffff00000001ULL;
    pp.p_false = 0.01;

    size_t m = calc_mi(max(n1, n2), pp.p_false);
    size_t m1 = m, m2 = m;

    mt19937_64 gen(1234567);

    auto rndP = [&](){
        uniform_int_distribution<uint64_t> d(1, pp.P - 2);
        return d(gen);
    };

    pp.h1 = LinearHash{ rndP(), rndP(), pp.P, m1 };
    pp.h2 = LinearHash{ rndP(), rndP(), pp.P, m1 };

    LinearHash g1{ pp.h1.a, pp.h1.b, pp.P, m2 };
    LinearHash g2{ pp.h2.a, pp.h2.b, pp.P, m2 };

    long t_step1 = tim.toc_ms();

    // ---------- 理论通信参数 ----------
    double alpha = 0.25;
    double lambda_bits = double(pp.lambda);
    double kappa_bits  = double(pp.kappa);
    (void)kappa_bits;

    double Nc1 = alpha * n1 + pp.p_false * (1.0 - alpha) * n1;
    double Nc2 = alpha * n2 + pp.p_false * (1.0 - alpha) * n2;

    double bJ1 = ceil(log2((double)max<size_t>(1, n1)));
    double bJ2 = ceil(log2((double)max<size_t>(1, n2)));
    double bJ  = max(bJ1, bJ2);

    // ---------- Step 2. 本地映射 ----------
    tim.tic();

    vector<UploadTuple> L1(n1), L2(n2);

    #pragma omp parallel for
    for(long long i = 0; i < (long long)n1; i++){
        uint64_t u1 = pp.h1(X1[i]);
        uint64_t u2 = pp.h2(X1[i]);
        L1[i] = UploadTuple{ (uint32_t)u1, (uint32_t)u2 };
    }

    #pragma omp parallel for
    for(long long i = 0; i < (long long)n2; i++){
        uint64_t v1 = g1(X2[i]);
        uint64_t v2 = g2(X2[i]);
        L2[i] = UploadTuple{ (uint32_t)v1, (uint32_t)v2 };
    }

    long t_step2_map = tim.toc_ms();

    // ---------- Step 2'. 单服务器 + P1 执行 tuple-VOPRF ----------
    tim.tic();

    LeaderTupleVOPRF voprf;
    voprf.setup(max(n1, n2));

    std::uniform_int_distribution<int> bit01(0,1);

    vector<uint64_t> B1(n1), B2(n2);

    #pragma omp parallel
    {
        mt19937_64 thr_gen(12345 + omp_get_thread_num());
        uniform_int_distribution<uint64_t> U64;

        #pragma omp for nowait
        for(long long i = 0; i < (long long)n1; i++){
            uint64_t U0 = U64(thr_gen), U1 = U64(thr_gen);
            int r = bit01(thr_gen);

            uint64_t packed = pack_u32_pair(L1[i].u1, L1[i].u2);
            B1[i] = voprf.oprf_tuple(i, U0, U1, r, packed);
        }
    }

    #pragma omp parallel
    {
        mt19937_64 thr_gen(54321 + omp_get_thread_num());
        uniform_int_distribution<uint64_t> U64;

        #pragma omp for nowait
        for(long long i = 0; i < (long long)n2; i++){
            uint64_t U0 = U64(thr_gen), U1 = U64(thr_gen);
            int r = bit01(thr_gen);

            uint64_t packed = pack_u32_pair(L2[i].u1, L2[i].u2);
            B2[i] = voprf.oprf_tuple(i, U0, U1, r, packed);
        }
    }

    long t_step2_oprf = tim.toc_ms();

    // ---------- Step 2''. 构造行分块承诺 ----------
    tim.tic();

    vector<uint64_t> leaves1(n1), leaves2(n2);

    #pragma omp parallel for
    for(long long i = 0; i < (long long)n1; i++){
        leaves1[i] = make_leaf_hash(X1[i], L1[i], B1[i]);
    }

    #pragma omp parallel for
    for(long long i = 0; i < (long long)n2; i++){
        leaves2[i] = make_leaf_hash(X2[i], L2[i], B2[i]);
    }

    RowBlockCommitment RC1, RC2;
    RC1.build(leaves1);
    RC2.build(leaves2);

    uint64_t Com1 = RC1.root();
    uint64_t Com2 = RC2.root();

    long t_step2_commit = tim.toc_ms();

    // ---------- 理论通信开销：Phase I ----------
    double bytes_plain_tuple_upload = double(n1 + n2) * 2.0 * sizeof(uint32_t);

    double bytes_voprf_total = double(n1 + n2) * 5.0 * sizeof(uint64_t);
    double bytes_voprf_p2_p1 = double(n2) * 5.0 * sizeof(uint64_t);

    double bytes_upload_blinded = double(n1 + n2) * sizeof(uint64_t);

    double bytes_commit = 2.0 * lambda_bits / 8.0;

    double bytes_return_J = (Nc1 + Nc2) * bJ / 8.0;

    double bytes_K_total = 2.0 * m1 * sizeof(KeyPairPerBin);

    double bytes_phase1_total =
        bytes_voprf_total +
        bytes_upload_blinded +
        bytes_commit +
        bytes_return_J +
        bytes_K_total;

    // ---------- 行号通信参数 ----------
    double bR = ceil_log2_double((double)max<size_t>(1, RC2.num_rows));

    // ==================== 服务器侧预筛 ====================
    tim.tic();

    unordered_map<uint64_t, vector<uint32_t>> bucket;
    bucket.reserve(B2.size() * 1.3);

    for(uint32_t i = 0; i < B2.size(); ++i){
        bucket[B2[i]].push_back(i);
    }

    vector<pair<uint32_t,uint32_t>> I_tilde_pairs;
    I_tilde_pairs.reserve(min(n1, n2));

    vector<uint8_t> mark1(n1, 0), mark2(n2, 0);

    for(uint32_t i = 0; i < B1.size(); ++i){
        auto it = bucket.find(B1[i]);
        if(it == bucket.end()) continue;

        for(uint32_t j : it->second){
            I_tilde_pairs.emplace_back(i, j);
            mark1[i] = 1;
            mark2[j] = 1;
        }
    }

    long t_step3 = tim.toc_ms();

    // ---------- Step 4. KeyGen (S) ----------
    tim.tic();

    KeySet KS; 
    KS.K.resize(m1);

    mt19937_64 gen2(20251019);
    uniform_int_distribution<uint64_t> U64;

    uint64_t global_s = U64(gen2);

    for(size_t b = 0; b < m1; ++b){
        KS.K[b].s   = global_s;
        KS.K[b].a_b = U64(gen2);
    }

    long t_step4 = tim.toc_ms();

    // ---------- Server 输出：候选索引集合 ----------
    vector<uint32_t> I1, I2;
    I1.reserve(n1); 
    I2.reserve(n2);

    for(uint32_t i = 0; i < n1; ++i) {
        if(mark1[i]) I1.push_back(i);
    }

    for(uint32_t j = 0; j < n2; ++j) {
        if(mark2[j]) I2.push_back(j);
    }

    // ---------- Step 5. 本地后处理 ----------
    tim.tic();

    vector<uint64_t> X1_tilde; 
    X1_tilde.reserve(I1.size());

    vector<uint64_t> X2_tilde; 
    X2_tilde.reserve(I2.size());

    vector<uint32_t> orig1_tilde; 
    orig1_tilde.reserve(I1.size());

    vector<uint32_t> orig2_tilde; 
    orig2_tilde.reserve(I2.size());

    for(uint32_t idx : I1){
        X1_tilde.push_back(X1[idx]);
        orig1_tilde.push_back(idx);
    }

    for(uint32_t idx : I2){
        X2_tilde.push_back(X2[idx]);
        orig2_tilde.push_back(idx);
    }

    long t_step5 = tim.toc_ms();

    // ==================== 第二阶段：OKVS/PaXoS 编码 token，并绑定行号 ====================
    // Bob 将过滤后的候选集合 X2_tilde 编码进 ObliviousDictionary。
    // Leader 对自己的候选元素 X1_tilde 执行 OKVS decode，获得 refinement token。
    // 这部分替换原先的 PILE_eval(t1)^PILE_eval(t2) 轻量化 token 逻辑。
    tim.tic();

    const int okvs_field_bits = 128;
    const int okvs_gamma = 40;
    const int okvs_field_bytes = (okvs_field_bits + 7) / 8;

    vector<uint64_t> okvs_keys = X2_tilde;
    vector<byte> okvs_values = make_okvs_values(okvs_keys, okvs_field_bytes);

    ObliviousDictionary okvs(static_cast<int>(okvs_keys.size()), okvs_field_bits, okvs_gamma);
    okvs.setKeysAndVals(okvs_keys, okvs_values);
    okvs.encode();

    long t_okvs_encode = tim.toc_ms();

    tim.tic();

    vector<TokenWithRow> Tprime(X1_tilde.size());

    #pragma omp parallel for
    for(long long i = 0; i < (long long)X1_tilde.size(); ++i){
        uint64_t x = X1_tilde[i];
        vector<byte> decoded = okvs.decodeBytes(x);
        uint64_t token = get_u64_le(decoded);

        uint32_t orig_idx = orig1_tilde[i];
        uint32_t row_id = row_id_of(orig_idx, RC1.row_size);
        Tprime[i] = TokenWithRow{token, row_id};
    }

    long t_on1 = tim.toc_ms();

    tim.tic();

    vector<TokenWithRow> T(X2_tilde.size());

    #pragma omp parallel for
    for(long long i = 0; i < (long long)X2_tilde.size(); ++i){
        uint64_t x = X2_tilde[i];
        uint64_t token = okvs_token_value(x);

        uint32_t orig_idx = orig2_tilde[i];
        uint32_t row_id = row_id_of(orig_idx, RC2.row_size);
        T[i] = TokenWithRow{token, row_id};
    }

    long t_on2 = tim.toc_ms();

    // ---------- 理论通信开销：Phase II ----------
    // 旧方案：每个候选元素发送一个 Merkle proof
    double bytes_T_old = Nc2 * lambda_bits / 8.0;
    double proof_bits_per_item_old = lambda_bits * bJ;
    double bytes_proofs_old = Nc2 * proof_bits_per_item_old / 8.0;
    double bytes_phase2_old_total = bytes_T_old + bytes_proofs_old;

    // 新方案：每个候选 token 附带 row_id，proof 按命中行去重发送
    double expected_intersection = alpha * double(n2);
    double expected_open_rows = expected_occupied_rows(expected_intersection, double(RC2.num_rows));

    double global_path_bits_per_row = lambda_bits * ceil_log2_double((double)max<size_t>(1, RC2.num_rows));
    double row_opening_bits = lambda_bits + global_path_bits_per_row;

    double bytes_T = Nc2 * (lambda_bits + bR) / 8.0;
    double bytes_return_rows_theory = expected_open_rows * bR / 8.0;
    double bytes_row_openings_theory = expected_open_rows * row_opening_bits / 8.0;
    double bytes_phase2_total = bytes_T + bytes_return_rows_theory + bytes_row_openings_theory;

    double bytes_total_comm = bytes_phase1_total + bytes_phase2_total;

    // ---------- 第二阶段：leader 提取交集 + 按行验证 ----------
    tim.tic();

    unordered_map<uint64_t, vector<uint32_t>> token_to_bob;
    token_to_bob.reserve(T.size() * 1.3);

    for(uint32_t j = 0; j < T.size(); ++j){
        token_to_bob[T[j].token].push_back(j);
    }

    vector<uint64_t> Intersection;
    Intersection.reserve(min(Tprime.size(), T.size()));

    size_t verify_cnt = 0;
    size_t verify_fail_cnt = 0;

    unordered_set<uint32_t> verified_rows;
    unordered_set<uint32_t> bad_rows;

    verified_rows.reserve(1024);
    bad_rows.reserve(1024);

    for(uint32_t i = 0; i < Tprime.size(); ++i){
        auto it = token_to_bob.find(Tprime[i].token);
        if(it == token_to_bob.end() || it->second.empty()) continue;

        auto& cand_list = it->second;

        while(!cand_list.empty()){
            uint32_t pos = cand_list.back();
            cand_list.pop_back();

            uint32_t row = T[pos].row;

            if(bad_rows.find(row) != bad_rows.end()) {
                continue;
            }

            if(verified_rows.find(row) == verified_rows.end()){
                RowOpening op = RC2.get_row_opening(row);
                uint64_t root = RowBlockCommitment::verify_global_root(op);

                verify_cnt++;

                if(root == Com2){
                    verified_rows.insert(row);
                } else {
                    bad_rows.insert(row);
                    verify_fail_cnt++;
                    continue;
                }
            }

            Intersection.push_back(Tprime[i].token);
            break;
        }

        if(cand_list.empty()) {
            token_to_bob.erase(it);
        }
    }

    size_t actual_open_rows = verified_rows.size() + bad_rows.size();

    double bytes_return_rows_actual = double(actual_open_rows) * bR / 8.0;
    double bytes_row_openings_actual = double(actual_open_rows) * row_opening_bits / 8.0;
    double bytes_phase2_actual_total = bytes_T + bytes_return_rows_actual + bytes_row_openings_actual;

    long t_on3 = tim.toc_ms();

    // ---------- 精确交集大小检查 ----------
    tim.tic();

    unordered_multiset<uint64_t> exact_set;
    exact_set.reserve(X2.size() * 2);

    for(auto v : X2) {
        exact_set.insert(v);
    }

    size_t exact_intersection_size = 0;

    for(auto v : X1){
        auto it = exact_set.find(v);
        if(it != exact_set.end()){
            exact_intersection_size++;
            exact_set.erase(it);
        }
    }

    long t_exact = tim.toc_ms();

    // ==================== 报表 ====================
    auto MB = [](double bytes){ 
        return bytes / 1024.0 / 1024.0; 
    };

    cout << "\n================ PF-MPSI (Row-Block Commitment Verification) ================\n";

    cout << "n1=" << n1 
         << ", n2=" << n2
         << ", m=" << m1
         << ", p_false=" << pp.p_false
         << ", alpha=" << alpha << "\n";

    cout << "lambda=" << lambda_bits 
         << " bits, kappa=" << kappa_bits << " bits\n";

    cout << "Com1=" << Com1 
         << ", Com2=" << Com2 << "\n";

    cout << "row_size=" << RC2.row_size 
         << ", num_rows=" << RC2.num_rows 
         << ", row_id_bits=" << bR << "\n";

    cout << "\n==== Phase I ====\n";
    cout << "Step1 Setup: " << t_step1 << " ms\n";
    cout << "Step2 Map+Tuple-VOPRF: " << t_step2_map + t_step2_oprf << " ms\n";
    cout << "Step2'' Row-block commitment: " << t_step2_commit << " ms\n";
    cout << "Step3 Pre-screen (S): " << t_step3 << " ms\n";
    cout << "Step3' KeyGen (S): " << t_step4 << " ms\n";
    cout << "Step4 Post-process: " << t_step5 << " ms\n";

    cout << "Phase I runtime: "
         << (t_step2_map + t_step2_oprf + t_step2_commit + t_step3 + t_step5)
         << " ms\n";

    // cout << "\n[Phase I communication]\n";

    // cout << "baseline upload of plain tuples : " 
    //      << fixed << setprecision(3)
    //      << MB(bytes_plain_tuple_upload) << " MB\n";

    // cout << "comm(VOPRF,P2<->P1)             : " 
    //      << MB(bytes_voprf_p2_p1) << " MB\n";

    // cout << "upload blinded tuples to S      : " 
    //      << MB(bytes_upload_blinded) << " MB\n";

    // cout << "comm(Com_i)                     : " 
    //      << MB(bytes_commit) << " MB\n";

    // cout << "return J_i                      : " 
    //      << MB(bytes_return_J) << " MB\n";

    // cout << "distribute K                    : " 
    //      << MB(bytes_K_total) << " MB\n";

    cout << "\n==== Phase II ====\n";

    cout << "P1 encode tokens T': " << t_on1 << " ms\n";
    cout << "P2 encode tokens T : " << t_on2 << " ms\n";
    cout << "P1 extract I + verify: " << t_on3 << " ms\n";

    // cout << "\n[Phase II communication]\n";

    // cout << "[old] upload T_i                : " 
    //      << MB(bytes_T_old) << " MB\n";

    // cout << "[old] per-item Merkle proofs    : " 
    //      << MB(bytes_proofs_old) << " MB\n";

    // cout << "[old] Phase II communication    : " 
    //      << MB(bytes_phase2_old_total) << " MB\n";

    // cout << "upload (T_i,row_id)             : " 
    //      << MB(bytes_T) << " MB\n";

    // cout << "return matched row_id [theory]  : " 
    //      << MB(bytes_return_rows_theory) << " MB\n";

    // cout << "row openings [theory]           : " 
    //      << MB(bytes_row_openings_theory) << " MB\n";

    // cout << "Phase II communication [theory] : " 
    //      << MB(bytes_phase2_total) << " MB\n";

    // cout << "return matched row_id [actual]  : " 
    //      << MB(bytes_return_rows_actual) << " MB\n";

    // cout << "row openings [actual]           : " 
    //      << MB(bytes_row_openings_actual) << " MB\n";

    // cout << "Phase II communication [actual] : " 
    //      << MB(bytes_phase2_actual_total) << " MB\n";

    // cout << "communication saving vs old [theory]: "
    //      << (bytes_phase2_old_total / max(1.0, bytes_phase2_total)) << "x\n";

    // cout << "\n==== VERIFICATION ====\n";

    // cout << "Opened/verified rows            : " 
    //      << verify_cnt << "\n";

    // cout << "Actual unique opened rows        : " 
    //      << actual_open_rows << "\n";

    // cout << "Verification failures           : " 
    //      << verify_fail_cnt << "\n";

    // cout << "\n==== TOTAL ====\n";

    // cout << "Total runtime                    : "
    //      << (t_step2_map + t_step2_oprf + t_step2_commit + t_step3 + t_step5 + t_on1 + t_on2 + t_on3)
    //      << " ms\n";

    // cout << "Total communication [theory]     : " 
    //      << MB(bytes_total_comm) << " MB\n";

    if(Intersection.size() != exact_intersection_size){
        cout << "\n[WARN] Result size differs from exact intersection size.\n";
        cout << "Possible reasons:\n";
        cout << "  (1) pre-screen false positives remain;\n";
        cout << "  (2) token collision / simplified prototype implementation;\n";
        cout << "  (3) runtime is measured from implementation, while communication is computed theoretically.\n";
    } else {
        cout << "\n[OK] Result size matches exact intersection size.\n";
    }

    return 0;
}