#include <openssl/rand.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>
#include <cmath>

using namespace std;

static string bytes_to_hex(const vector<unsigned char>& buf, size_t hex_len) {
    static const char* H = "0123456789ABCDEF";
    string out;
    out.reserve(buf.size() * 2);
    for (unsigned char b : buf) {
        out.push_back(H[b >> 4]);
        out.push_back(H[b & 0x0F]);
    }
    if (out.size() > hex_len) out.resize(hex_len);
    return out;
}

static string random_kbit_hex(int kappa) {
    const int byte_len = (kappa + 7) / 8;
    const int hex_len  = (kappa + 3) / 4;
    vector<unsigned char> buf(byte_len);
    if (RAND_bytes(buf.data(), byte_len) != 1) {
        throw runtime_error("RAND_bytes failed while generating dataset element");
    }
    return bytes_to_hex(buf, static_cast<size_t>(hex_len));
}

static string n_to_label(size_t N) {
    // If N is exactly 2^e, use 2^e; otherwise use decimal N.
    size_t x = N;
    int e = 0;
    while (x > 1 && (x % 2 == 0)) { x >>= 1; ++e; }
    if (x == 1) return "2^" + to_string(e);
    return to_string(N);
}

int main(int argc, char* argv[]) {
    size_t N = 1048576;
    double alpha = 0.25;
    int kappa = 128;
    string dir = "EOOPSI_data";

    if (argc >= 2) N = stoull(argv[1]);
    if (argc >= 3) alpha = stod(argv[2]);
    if (argc >= 4) kappa = stoi(argv[3]);
    if (argc >= 5) dir = argv[4];

    if (alpha < 0.0 || alpha > 1.0) {
        cerr << "alpha must be in [0,1]\n";
        return 1;
    }
    if (N == 0) {
        cerr << "N must be positive\n";
        return 1;
    }
    if (kappa <= 0) {
        cerr << "kappa must be positive\n";
        return 1;
    }

    filesystem::create_directories(dir);

    const size_t n_inter = static_cast<size_t>(llround(alpha * static_cast<double>(N)));
    const string label = n_to_label(N) + "_" + to_string(alpha).substr(0, 4);
    const string fileA = dir + "/" + label + "_Alice.txt";
    const string fileB = dir + "/" + label + "_Bob.txt";

    cout << "Generating datasets\n";
    cout << "  N       = " << N << "\n";
    cout << "  alpha   = " << alpha << "\n";
    cout << "  kappa   = " << kappa << " bits\n";
    cout << "  output  = " << dir << "\n";

    unordered_set<string> intersection;
    unordered_set<string> Aset;
    unordered_set<string> Bset;
    intersection.reserve(n_inter * 2 + 16);
    Aset.reserve(N * 2);
    Bset.reserve(N * 2);

    while (intersection.size() < n_inter) {
        intersection.insert(random_kbit_hex(kappa));
    }

    Aset = intersection;
    while (Aset.size() < N) {
        Aset.insert(random_kbit_hex(kappa));
    }

    Bset = intersection;
    while (Bset.size() < N) {
        string x = random_kbit_hex(kappa);
        if (Aset.find(x) == Aset.end() || intersection.find(x) != intersection.end()) {
            Bset.insert(std::move(x));
        }
    }

    ofstream fa(fileA), fb(fileB);
    if (!fa || !fb) {
        cerr << "failed to open output files\n";
        return 1;
    }

    // Interleave common and private values so every file prefix approximates
    // the requested intersection ratio. This makes --max-elements useful for
    // fast, representative benchmark samples.
    vector<string> common_items, a_only, b_only;
    common_items.reserve(n_inter);
    a_only.reserve(N - n_inter);
    b_only.reserve(N - n_inter);
    for (const auto& x : intersection) common_items.push_back(x);
    for (const auto& x : Aset) {
        if (intersection.find(x) == intersection.end()) a_only.push_back(x);
    }
    for (const auto& x : Bset) {
        if (intersection.find(x) == intersection.end()) b_only.push_back(x);
    }

    size_t common_idx = 0, a_idx = 0, b_idx = 0;
    for (size_t i = 0; i < N; ++i) {
        const bool use_common = ((i + 1) * n_inter) / N > (i * n_inter) / N;
        if (use_common) {
            fa << common_items[common_idx] << '\n';
            fb << common_items[common_idx] << '\n';
            ++common_idx;
        } else {
            fa << a_only[a_idx++] << '\n';
            fb << b_only[b_idx++] << '\n';
        }
    }

    cout << "Done\n";
    cout << "  Alice: " << fileA << " (" << Aset.size() << " items)\n";
    cout << "  Bob:   " << fileB << " (" << Bset.size() << " items)\n";
    cout << "  True intersection: " << intersection.size() << " elements\n";
    cout << "  Prefixes: intersection ratio preserved within 1/N rounding\n";
    return 0;
}
