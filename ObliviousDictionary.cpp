#include "ObliviousDictionary_integrated.h"

#include <algorithm>
#include <chrono>
#include <iomanip>
#include <limits>
#include <queue>
#include <sstream>
#include <stdexcept>
#include <string>

using namespace std;
using namespace NTL;
using namespace std::chrono;

namespace {

// -----------------------------------------------------------------------------
// Internal helpers for the OKVS/PaXoS-style backend.
// These helpers are intentionally kept in this translation unit so that the
// public header remains compact and the backend can be replaced independently.
// -----------------------------------------------------------------------------

static inline GF2E gf_zero() { return to_GF2E(0); }
static inline GF2E gf_one()  { return to_GF2E(1); }

static inline bool gf_is_zero(const GF2E& x) {
    return IsZero(x);
}

static inline size_t checked_mul_size(size_t a, size_t b, const string& what) {
    if (a != 0 && b > numeric_limits<size_t>::max() / a) {
        throw overflow_error("size overflow while computing " + what);
    }
    return a * b;
}

static vector<unsigned char> secure_random_bytes(size_t n) {
    vector<unsigned char> out(n);
    if (n == 0) return out;
    if (RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
        throw runtime_error("OpenSSL RAND_bytes failed");
    }
    return out;
}

static vector<uint64_t> collect_residual_keys(const unordered_set<uint64_t, Hasher>& first,
                                              int tableRealSize) {
    vector<uint64_t> residual;
    for (int pos = 0; pos < tableRealSize; ++pos) {
        for (auto it = first.begin(pos), ed = first.end(pos); it != ed; ++it) {
            residual.push_back(*it);
        }
    }
    return residual;
}

static string gf2e_to_hex(const GF2E& x, int fieldSizeBytes) {
    vector<unsigned char> buf(static_cast<size_t>(fieldSizeBytes));
    BytesFromGF2X(buf.data(), rep(x), fieldSizeBytes);

    static const char* hex = "0123456789abcdef";
    string s;
    s.reserve(buf.size() * 2);
    for (unsigned char c : buf) {
        s.push_back(hex[c >> 4]);
        s.push_back(hex[c & 0x0f]);
    }
    return s;
}

struct OkvsBuildStats {
    int insertedKeys = 0;
    int tableSize = 0;
    int peeledKeys = 0;
    int residualKeys = 0;
    int residualEquations = 0;
    int residualVariables = 0;
    long initMs = 0;
    long fillMs = 0;
    long peelMs = 0;
    long solveMs = 0;
    long unpeelMs = 0;
};

static inline long elapsed_ms(high_resolution_clock::time_point start) {
    return duration_cast<milliseconds>(high_resolution_clock::now() - start).count();
}

} // namespace

// -----------------------------------------------------------------------------
// Finite-field initialization and linear solver
// -----------------------------------------------------------------------------

void initField(int fieldSize) {
    if (fieldSize <= 0) {
        throw invalid_argument("fieldSize must be positive");
    }

    GF2X irreducible_poly;
    BuildIrred(irreducible_poly, fieldSize);
    GF2E::init(irreducible_poly);
}

int solve_api(const GF2EMatrix& A,
              const GF2EVector& B,
              GF2EVector& X,
              int /*fieldSize*/) {
    const size_t rows = A.size();
    if (rows == 0) return -1;
    if (B.size() != rows) return -2;

    const size_t cols = A[0].size();
    if (cols == 0) return -3;

    for (size_t i = 0; i < rows; ++i) {
        if (A[i].size() != cols) return -4;
    }

    // Augmented matrix [A | B].  We perform Gauss-Jordan elimination over GF(2^k).
    GF2EMatrix aug(rows, GF2EVector(cols + 1, gf_zero()));
    for (size_t i = 0; i < rows; ++i) {
        for (size_t j = 0; j < cols; ++j) {
            aug[i][j] = A[i][j];
        }
        aug[i][cols] = B[i];
    }

    size_t rank = 0;
    vector<size_t> pivotColumns;
    pivotColumns.reserve(min(rows, cols));

    for (size_t col = 0; col < cols && rank < rows; ++col) {
        size_t pivot = rank;
        while (pivot < rows && gf_is_zero(aug[pivot][col])) {
            ++pivot;
        }
        if (pivot == rows) continue;

        if (pivot != rank) {
            swap(aug[pivot], aug[rank]);
        }

        // Normalize pivot row.  In GF(2^k), every nonzero pivot is invertible.
        GF2E invPivot = inv(aug[rank][col]);
        for (size_t k = col; k <= cols; ++k) {
            aug[rank][k] *= invPivot;
        }

        // Eliminate all other rows to directly obtain a reduced row echelon form.
        for (size_t r = 0; r < rows; ++r) {
            if (r == rank || gf_is_zero(aug[r][col])) continue;
            GF2E factor = aug[r][col];
            for (size_t k = col; k <= cols; ++k) {
                aug[r][k] -= factor * aug[rank][k];
            }
        }

        pivotColumns.push_back(col);
        ++rank;
    }

    // Detect inconsistent equations: 0 = nonzero.
    for (size_t r = rank; r < rows; ++r) {
        bool zeroLeft = true;
        for (size_t c = 0; c < cols; ++c) {
            if (!gf_is_zero(aug[r][c])) {
                zeroLeft = false;
                break;
            }
        }
        if (zeroLeft && !gf_is_zero(aug[r][cols])) {
            return -5;
        }
    }

    // If the system is underdetermined, free variables are set to zero.  This is
    // sufficient for OKVS encoding because any satisfying assignment is valid.
    X.assign(cols, gf_zero());
    for (size_t i = 0; i < pivotColumns.size(); ++i) {
        X[pivotColumns[i]] = aug[i][cols];
    }
    return 0;
}

// -----------------------------------------------------------------------------
// ObliviousDictionary lifecycle
// -----------------------------------------------------------------------------

ObliviousDictionary::ObliviousDictionary(int hashSize_, int fieldSize_, int gamma_)
    : hashSize(hashSize_),
      tableRealSize(0),
      fieldSize(fieldSize_),
      fieldSizeBytes(0),
      gamma(gamma_),
      firstSeed(1),
      secondSeed(2),
      dhSeed(3),
      peelingCounter(0),
      DH(Hasher(dhSeed)) {

    if (hashSize < 0) {
        throw invalid_argument("hashSize must be non-negative");
    }
    if (fieldSize <= 0) {
        throw invalid_argument("fieldSize must be positive");
    }
    if (gamma < 0 || gamma >= 64) {
        throw invalid_argument("gamma must be in [0, 63]");
    }

    initField(fieldSize);
    fieldSizeBytes = (fieldSize + 7) / 8;

    // Generate a real random seed once to ensure OpenSSL is linked and available.
    // The current artifact keeps public hash seeds deterministic for reproducible
    // benchmarking; replacing firstSeed/secondSeed/dhSeed by sampled seeds is easy.
    (void)secure_random_bytes(16);

    createSets();
    variables.assign(static_cast<size_t>(2 * tableRealSize + gamma), gf_zero());
    sign.assign(static_cast<size_t>(2 * tableRealSize), 0);
}

void ObliviousDictionary::createSets() {
    const size_t requestedBuckets = static_cast<size_t>(max(1, hashSize)) * 12 / 10 + 16;
    first = unordered_set<uint64_t, Hasher>(requestedBuckets, Hasher(firstSeed));
    second = unordered_set<uint64_t, Hasher>(requestedBuckets, Hasher(secondSeed));
    tableRealSize = static_cast<int>(first.bucket_count());

    cout << "[OKVS] hashSize=" << hashSize
         << ", tableRealSize=" << tableRealSize
         << ", fieldSize=" << fieldSize
         << ", gamma=" << gamma << endl;
}

void ObliviousDictionary::init(int count) {
    if (count < 0) {
        throw invalid_argument("OKVS init count must be non-negative");
    }
    if (static_cast<int>(keys.size()) < count) {
        throw runtime_error("OKVS init received fewer keys than count");
    }

    const size_t requiredValueBytes = checked_mul_size(static_cast<size_t>(count),
                                                       static_cast<size_t>(fieldSizeBytes),
                                                       "OKVS value buffer");
    if (values.size() < requiredValueBytes) {
        throw runtime_error("OKVS value buffer is shorter than count * fieldSizeBytes");
    }

    vals.clear();
    vals.reserve(static_cast<size_t>(count) * 2 + 1);

    GF2X tmp;
    for (int i = 0; i < count; ++i) {
        GF2XFromBytes(tmp, values.data() + static_cast<size_t>(i) * fieldSizeBytes, fieldSizeBytes);
        vals[keys[i]] = to_GF2E(tmp);
    }

    first.clear();
    second.clear();
    peelingVector.clear();
    peelingVector.reserve(static_cast<size_t>(count));
    peelingCounter = 0;

    variables.assign(static_cast<size_t>(2 * tableRealSize + gamma), gf_zero());
    sign.assign(static_cast<size_t>(2 * tableRealSize), 0);
}

// -----------------------------------------------------------------------------
// Position decoding: key -> two sparse graph vertices + gamma dense positions
// -----------------------------------------------------------------------------

uint64_t ObliviousDictionary::getDHBits(uint64_t key) {
    if (gamma == 0) return 0;
    uint64_t bits = DH(key);
    return bits >> (64 - gamma);
}

int ObliviousDictionary::dec(uint64_t key, vector<int>& indices) {
    if (indices.size() < static_cast<size_t>(gamma + 2)) {
        indices.resize(static_cast<size_t>(gamma + 2));
    }
    fill(indices.begin(), indices.end(), 0);

    indices[0] = static_cast<int>(first.bucket(key));
    indices[1] = static_cast<int>(second.bucket(key));

    int counter = 2;
    uint64_t dhBits = getDHBits(key);
    for (int j = 0; j < gamma; ++j) {
        if ((dhBits & 1ULL) != 0ULL) {
            indices[counter++] = j;
        }
        dhBits >>= 1;
    }
    return counter;
}

// -----------------------------------------------------------------------------
// Peeling stage over the two-hash sparse graph
// -----------------------------------------------------------------------------

void ObliviousDictionary::fillTables() {
    first.clear();
    second.clear();
    first.reserve(static_cast<size_t>(hashSize) * 2 + 1);
    second.reserve(static_cast<size_t>(hashSize) * 2 + 1);

    // unordered_set is not thread-safe, so this insertion is deliberately kept
    // sequential.  The main protocol can still parallelize higher-level stages.
    for (int i = 0; i < hashSize; ++i) {
        first.insert(keys[i]);
        second.insert(keys[i]);
    }
}

void ObliviousDictionary::peeling() {
    peelingVector.clear();
    peelingVector.reserve(static_cast<size_t>(hashSize));
    peelingCounter = 0;

    queue<pair<int, int>> q;  // first: table id 0/1, second: bucket id

    auto push_singletons = [&]() {
        for (int pos = 0; pos < tableRealSize; ++pos) {
            if (first.bucket_size(pos) == 1)  q.emplace(0, pos);
            if (second.bucket_size(pos) == 1) q.emplace(1, pos);
        }
    };

    push_singletons();

    while (!q.empty()) {
        const int which = q.front().first;
        const int pos = q.front().second;
        q.pop();

        unordered_set<uint64_t, Hasher>& active = (which == 0) ? first : second;
        unordered_set<uint64_t, Hasher>& other  = (which == 0) ? second : first;

        if (pos < 0 || pos >= tableRealSize) continue;
        if (active.bucket_size(pos) != 1) continue;

        uint64_t key = *active.begin(pos);
        peelingVector.push_back(key);
        ++peelingCounter;

        const int otherBucket = static_cast<int>(other.bucket(key));
        active.erase(key);
        other.erase(key);

        // Removing one edge may create a new singleton on the opposite side.
        if (otherBucket >= 0 && otherBucket < tableRealSize && other.bucket_size(otherBucket) == 1) {
            q.emplace(1 - which, otherBucket);
        }
    }

    cout << "[OKVS] peeling removed " << peelingCounter
         << " / " << hashSize << " keys; residual="
         << (hashSize - peelingCounter) << endl;
}

// -----------------------------------------------------------------------------
// Residual core solving
// -----------------------------------------------------------------------------

void ObliviousDictionary::generateExternalToolValues() {
    vector<uint64_t> residualKeys = collect_residual_keys(first, tableRealSize);
    const int rowCount = static_cast<int>(residualKeys.size());

    if (rowCount == 0) {
        cout << "[OKVS] residual core is empty; linear solving skipped" << endl;
        return;
    }

    unordered_map<uint64_t, int> firstTableCols;
    unordered_map<uint64_t, int> secondTableCols;
    firstTableCols.reserve(static_cast<size_t>(rowCount) * 2 + 1);
    secondTableCols.reserve(static_cast<size_t>(rowCount) * 2 + 1);

    int colCountA = 0;
    int colCountB = 0;

    // First pass: assign compact column ids to only the residual buckets touched
    // by the remaining 2-core.  This keeps the linear system substantially
    // smaller than the full tableRealSize representation.
    for (uint64_t key : residualKeys) {
        const uint64_t posA = first.bucket(key);
        const uint64_t posB = second.bucket(key);
        if (firstTableCols.find(posA) == firstTableCols.end()) {
            firstTableCols.emplace(posA, colCountA++);
        }
        if (secondTableCols.find(posB) == secondTableCols.end()) {
            secondTableCols.emplace(posB, colCountB++);
        }
    }

    const int leftOffset = 0;
    const int rightOffset = colCountA;
    const int denseOffset = colCountA + colCountB;
    const int featureCols = colCountA + colCountB + gamma;

    GF2EMatrix matrix(static_cast<size_t>(rowCount), GF2EVector(static_cast<size_t>(featureCols), gf_zero()));
    GF2EVector rhs(static_cast<size_t>(rowCount), gf_zero());

    for (int r = 0; r < rowCount; ++r) {
        const uint64_t key = residualKeys[static_cast<size_t>(r)];
        const uint64_t posA = first.bucket(key);
        const uint64_t posB = second.bucket(key);

        const int colA = leftOffset + firstTableCols[posA];
        const int colB = rightOffset + secondTableCols[posB];
        matrix[static_cast<size_t>(r)][static_cast<size_t>(colA)] = gf_one();
        matrix[static_cast<size_t>(r)][static_cast<size_t>(colB)] = gf_one();

        uint64_t dhBits = getDHBits(key);
        for (int bit = 0; bit < gamma; ++bit) {
            if ((dhBits & 1ULL) != 0ULL) {
                matrix[static_cast<size_t>(r)][static_cast<size_t>(denseOffset + bit)] = gf_one();
            }
            dhBits >>= 1;
        }

        auto itVal = vals.find(key);
        if (itVal == vals.end()) {
            throw runtime_error("residual key not found in value map");
        }
        rhs[static_cast<size_t>(r)] = itVal->second;
    }

    GF2EVector slimSolution;
    const int rc = solve_api(matrix, rhs, slimSolution, fieldSize);
    if (rc != 0) {
        throw runtime_error("OKVS residual linear solver failed with code " + to_string(rc));
    }

    // Copy compact solution back to full OKVS variable array.
    for (const auto& p : firstTableCols) {
        variables[static_cast<size_t>(p.first)] = slimSolution[static_cast<size_t>(leftOffset + p.second)];
        sign[static_cast<size_t>(p.first)] = 1;
    }
    for (const auto& p : secondTableCols) {
        variables[static_cast<size_t>(tableRealSize + p.first)] = slimSolution[static_cast<size_t>(rightOffset + p.second)];
        sign[static_cast<size_t>(tableRealSize + p.first)] = 1;
    }
    for (int bit = 0; bit < gamma; ++bit) {
        variables[static_cast<size_t>(2 * tableRealSize + bit)] = slimSolution[static_cast<size_t>(denseOffset + bit)];
    }

    cout << "[OKVS] solved residual system: rows=" << rowCount
         << ", leftCols=" << colCountA
         << ", rightCols=" << colCountB
         << ", denseCols=" << gamma
         << ", totalCols=" << featureCols << endl;
}

// -----------------------------------------------------------------------------
// Unpeeling: assign variables for peeled edges in reverse order
// -----------------------------------------------------------------------------

void ObliviousDictionary::unpeeling() {
    vector<int> indices(static_cast<size_t>(gamma + 2));

    while (peelingCounter > 0) {
        const uint64_t key = peelingVector[static_cast<size_t>(--peelingCounter)];
        const int indicesSize = dec(key, indices);

        GF2E denseContribution = gf_zero();
        for (int j = 2; j < indicesSize; ++j) {
            denseContribution += variables[static_cast<size_t>(2 * tableRealSize + indices[j])];
        }

        const int leftIndex = indices[0];
        const int rightIndex = tableRealSize + indices[1];

        auto itVal = vals.find(key);
        if (itVal == vals.end()) {
            throw runtime_error("peeled key not found in value map");
        }
        const GF2E target = itVal->second;

        const bool leftAssigned = sign[static_cast<size_t>(leftIndex)] != 0;
        const bool rightAssigned = sign[static_cast<size_t>(rightIndex)] != 0;

        if (!leftAssigned && rightAssigned) {
            variables[static_cast<size_t>(leftIndex)] =
                target + variables[static_cast<size_t>(rightIndex)] + denseContribution;
            sign[static_cast<size_t>(leftIndex)] = 1;
        } else if (leftAssigned && !rightAssigned) {
            variables[static_cast<size_t>(rightIndex)] =
                target + variables[static_cast<size_t>(leftIndex)] + denseContribution;
            sign[static_cast<size_t>(rightIndex)] = 1;
        } else if (!leftAssigned && !rightAssigned) {
            // Both endpoints are free.  Assign the left endpoint to zero and solve
            // the right endpoint.  This deterministic choice is enough to satisfy
            // the linear equation and keeps experiments reproducible.
            variables[static_cast<size_t>(leftIndex)] = gf_zero();
            sign[static_cast<size_t>(leftIndex)] = 1;
            variables[static_cast<size_t>(rightIndex)] =
                target + variables[static_cast<size_t>(leftIndex)] + denseContribution;
            sign[static_cast<size_t>(rightIndex)] = 1;
        } else {
            // Both endpoints are already assigned; verify consistency.  This should
            // only happen for duplicate keys or unusual hash-graph structures.
            GF2E decoded = variables[static_cast<size_t>(leftIndex)] +
                           variables[static_cast<size_t>(rightIndex)] +
                           denseContribution;
            if (decoded != target) {
                throw runtime_error("OKVS unpeeling consistency check failed");
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Public encode/decode interface
// -----------------------------------------------------------------------------

void ObliviousDictionary::encode() {
    if (keys.empty()) {
        throw runtime_error("OKVS encode called with no keys");
    }

    if (static_cast<int>(keys.size()) != hashSize) {
        hashSize = static_cast<int>(keys.size());
        createSets();
    }

    const size_t requiredValueBytes = checked_mul_size(keys.size(),
                                                       static_cast<size_t>(fieldSizeBytes),
                                                       "OKVS encode value buffer");
    if (values.size() < requiredValueBytes) {
        throw runtime_error("OKVS encode received an insufficient value buffer");
    }

    OkvsBuildStats stats;
    stats.insertedKeys = hashSize;
    stats.tableSize = tableRealSize;

    auto start = high_resolution_clock::now();
    init(hashSize);
    stats.initMs = elapsed_ms(start);

    start = high_resolution_clock::now();
    fillTables();
    stats.fillMs = elapsed_ms(start);

    start = high_resolution_clock::now();
    peeling();
    stats.peelMs = elapsed_ms(start);
    stats.peeledKeys = static_cast<int>(peelingVector.size());
    stats.residualKeys = hashSize - stats.peeledKeys;

    start = high_resolution_clock::now();
    generateExternalToolValues();
    stats.solveMs = elapsed_ms(start);

    start = high_resolution_clock::now();
    unpeeling();
    stats.unpeelMs = elapsed_ms(start);

    cout << "[OKVS] encode finished"
         << " | init=" << stats.initMs << " ms"
         << " | fill=" << stats.fillMs << " ms"
         << " | peel=" << stats.peelMs << " ms"
         << " | solve=" << stats.solveMs << " ms"
         << " | unpeel=" << stats.unpeelMs << " ms"
         << endl;
}

GF2E ObliviousDictionary::decodeGF2E(uint64_t key) {
    if (variables.empty()) {
        throw runtime_error("OKVS decode called before encode");
    }

    vector<int> indices(static_cast<size_t>(gamma + 2));
    const int indicesSize = dec(key, indices);

    GF2E acc = variables[static_cast<size_t>(indices[0])] +
               variables[static_cast<size_t>(tableRealSize + indices[1])];

    for (int j = 2; j < indicesSize; ++j) {
        acc += variables[static_cast<size_t>(2 * tableRealSize + indices[j])];
    }
    return acc;
}

vector<byte> ObliviousDictionary::decodeBytes(uint64_t key) {
    vector<byte> out(static_cast<size_t>(fieldSizeBytes));
    GF2E val = decodeGF2E(key);
    BytesFromGF2X(out.data(), rep(val), fieldSizeBytes);
    return out;
}

void ObliviousDictionary::checkOutput() {
    if (vals.empty()) {
        cout << "[OKVS] checkOutput skipped: no encoded values" << endl;
        return;
    }

    size_t bad = 0;
    const size_t maxPrinted = 5;

    for (int i = 0; i < hashSize; ++i) {
        const uint64_t key = keys[static_cast<size_t>(i)];
        const GF2E got = decodeGF2E(key);
        const GF2E expected = vals[key];

        if (got != expected) {
            if (bad < maxPrinted) {
                cout << "[OKVS] mismatch at i=" << i
                     << " key=" << key
                     << " expected=" << gf2e_to_hex(expected, fieldSizeBytes)
                     << " got=" << gf2e_to_hex(got, fieldSizeBytes)
                     << endl;
            }
            ++bad;
        }
    }

    if (bad == 0) {
        cout << "[OKVS] all inserted keys decode correctly" << endl;
    } else {
        cout << "[OKVS] total mismatches=" << bad << endl;
        throw runtime_error("OKVS checkOutput failed");
    }
}

bool ObliviousDictionary::hasLoop() {
    // After peeling, any nonempty first table bucket indicates that a residual
    // 2-core existed and was handled by the finite-field linear solver.
    for (int position = 0; position < tableRealSize; ++position) {
        if (first.bucket_size(position) > 0) {
            return true;
        }
    }
    return false;
}
