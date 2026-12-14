/*
 * SPDX-FileCopyrightText: 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "android.hardware.biometrics.face-service.xiaomi"

#include "AuthEngine.h"

#include <android-base/logging.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <unistd.h>
#include <ziparchive/zip_archive.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#include <algorithm>
#include <atomic>
#include <bit>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <limits>
#include <mutex>
#include <numeric>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "MG.h"
#include "ST.h"

namespace aidl::android::hardware::biometrics::face {

namespace {

constexpr const char* kResources = "/vendor/etc/faceunlock/resources.zip";

}  // namespace

namespace st {

class Engine final : public FaceBackend {
  public:
    static void setCmdline(char* cmdline, size_t size);
    static constexpr int kEnrollFrames = 1;
    ~Engine() override;
    bool init() override;

    std::optional<Error> beginEnroll(int sensorOrientation) override;
    Result enroll(const Frame& frame) override;
    std::optional<Error> beginAuthenticate(int sensorOrientation, bool requireAttention,
                                           int faceId) override;
    Result authenticate(const Frame& frame) override;
    bool removeFace(int faceId) override;

  private:
    static bool withStockCmdline(const std::function<bool()>& fn);

    bool loadSymbols();
    bool initLocked();
    void deinit();

    static char* sCmdline;
    static size_t sCmdlineSize;

    bool mInitialized = false;
    void* mLib = nullptr;
    int mConfig = 0;
    int mAccepted = 0;
    int mFaceId = -1;

#define ST_FN(ret, name, ...) ret (*name)(__VA_ARGS__) = nullptr
    ST_FN(int, initLicense, const char*);
    ST_FN(int, authInit, const char*, int);
    ST_FN(void, authDeinit);
    ST_FN(int, authReset);
    ST_FN(int, setFaceOrientation, int);
    ST_FN(int, setImageNumber, int);
    ST_FN(int, authEnroll, const st::st_image_t*, int, int*);
    ST_FN(int, authUnlock, const st::st_image_t*, int, const int*, int);
    ST_FN(int, deleteFace, int);
#undef ST_FN
};

namespace {

constexpr const char* kCmdline = "com.miui.face";
constexpr const char* kVendorLibraries[] = {
        "/vendor/lib64/libstfaceunlockocl.so",
        "/vendor/lib64/libstfaceunlockppl.so",
};
constexpr const char* kResourcesLibrary =
        "/vendor/etc/faceunlock/resources.zip!/lib/arm64-v8a/libstfaceunlockocl.so";
constexpr const char* kDexEntry = "classes.dex";
constexpr std::string_view kLicenseMarker = "License Product: FaceAuth";
constexpr const char* kTemplateDir = "/data/vendor/face/st_auth";

bool readEntry(const char* name, std::string* out) {
    ZipArchiveHandle archive = nullptr;
    ZipEntry64 entry;
    bool ok = OpenArchive(kResources, &archive) == 0 && FindEntry(archive, name, &entry) == 0;
    if (ok) {
        out->resize(entry.uncompressed_length);
        ok = ExtractToMemory(archive, &entry, reinterpret_cast<uint8_t*>(out->data()),
                             out->size()) == 0;
    }
    CloseArchive(archive);
    return ok;
}

// The SDK license is a string constant in the app's DEX file.
std::optional<std::string> findLicense(const std::string& dex) {
    auto u32 = [&](size_t off) -> std::optional<uint32_t> {
        if (off > dex.size() || dex.size() - off < sizeof(uint32_t)) return std::nullopt;
        uint32_t value;
        memcpy(&value, dex.data() + off, sizeof(value));
        return value;
    };

    auto count = u32(0x38), table = u32(0x3c);
    if (dex.compare(0, 4, "dex\n") != 0 || !count || !table) return std::nullopt;

    for (uint32_t i = 0; i < *count; i++) {
        auto offset = u32(*table + static_cast<size_t>(i) * sizeof(uint32_t));
        if (!offset) return std::nullopt;

        // Skip the ULEB128 length before reading the NUL-terminated MUTF-8 string.
        size_t start = *offset;
        while (start < dex.size() && (dex[start] & 0x80)) start++;
        size_t end = dex.find('\0', ++start);
        if (end == std::string::npos) return std::nullopt;

        std::string_view string(dex.data() + start, end - start);
        if (string.find(kLicenseMarker) != std::string_view::npos) return std::string(string);
    }
    return std::nullopt;
}

st_image_t toImage(const Frame& frame) {
    return {frame.nv21, ST_PIX_FMT_NV21, frame.width, frame.height, frame.width};
}

int faceOrientation(int sensorOrientation) {
    switch (sensorOrientation) {
        case 0:
            return ST_FACE_UP;
        case 90:
            return ST_FACE_LEFT;
        case 180:
            return ST_FACE_DOWN;
        default:
            return ST_FACE_RIGHT;
    }
}

AcquiredInfo toAcquiredInfo(int status) {
    switch (status) {
        case ST_AUTH_OK:
        case ST_AUTH_ENROLL_KEEP:
        case ST_AUTH_ENROLL_OK:
        case ST_AUTH_UNLOCK_OK:
        case ST_AUTH_UNLOCK_FAILED:
            return AcquiredInfo::GOOD;
        case ST_AUTH_NO_FACE:
        case ST_AUTH_QUALITY_FACE_MISS:
            return AcquiredInfo::NOT_DETECTED;
        case ST_AUTH_EYE_CLOSE:
            return AcquiredInfo::POOR_GAZE;
        case ST_AUTH_OVER_EXPOSE:
        case ST_AUTH_QUALITY_BRIGHT_HIGH:
            return AcquiredInfo::TOO_BRIGHT;
        case ST_AUTH_QUALITY_BRIGHT_LOW:
            return AcquiredInfo::TOO_DARK;
        case ST_AUTH_EYE_BLOCKED:
        case ST_AUTH_MOUTH_BLOCKED:
        case ST_AUTH_QUALITY_MOUTH:
        case ST_AUTH_QUALITY_OCCLUSION:
            return AcquiredInfo::FACE_OBSCURED;
        case ST_AUTH_FACE_UP:
        case ST_AUTH_FACE_DOWN:
            return AcquiredInfo::TILT_TOO_EXTREME;
        case ST_AUTH_FACE_LEFT:
        case ST_AUTH_FACE_RIGHT:
            return AcquiredInfo::PAN_TOO_EXTREME;
        case ST_AUTH_QUALITY_SHARP:
            return AcquiredInfo::TOO_MUCH_MOTION;
        case ST_AUTH_QUALITY_DISTANCE:
        case ST_AUTH_QUALITY_FACE_SMALL:
            return AcquiredInfo::TOO_FAR;
        case ST_AUTH_QUALITY_FACE_BIG:
            return AcquiredInfo::TOO_CLOSE;
        default:
            return AcquiredInfo::INSUFFICIENT;
    }
}

}  // namespace

char* Engine::sCmdline = nullptr;
size_t Engine::sCmdlineSize = 0;

void Engine::setCmdline(char* cmdline, size_t size) {
    sCmdline = cmdline;
    sCmdlineSize = size;
}

bool Engine::withStockCmdline(const std::function<bool()>& fn) {
    if (!sCmdline || sCmdlineSize <= strlen(kCmdline)) {
        LOG(ERROR) << "Unable to present cmdline";
        return false;
    }
    std::string saved(sCmdline, sCmdlineSize);
    memset(sCmdline, 0, sCmdlineSize);
    strcpy(sCmdline, kCmdline);
    bool ret = fn();
    memcpy(sCmdline, saved.data(), sCmdlineSize);
    return ret;
}

Engine::~Engine() {
    deinit();
}

bool Engine::loadSymbols() {
    if (mLib) return true;

    // Some stock apps bundle the engine in their APK, others install it as a system library.
    auto vendor = std::find_if(std::begin(kVendorLibraries), std::end(kVendorLibraries),
                               [](const char* path) { return access(path, F_OK) == 0; });
    const char* path = vendor != std::end(kVendorLibraries) ? *vendor : kResourcesLibrary;
    void* lib = dlopen(path, RTLD_NOW);
    if (!lib) {
        LOG(ERROR) << "Failed to load " << path << ": " << dlerror();
        return false;
    }

    bool ok = true;
    auto load = [&](auto& fn, const char* name) {
        fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(dlsym(lib, name));
        if (!fn) {
            LOG(ERROR) << "Missing symbol " << name;
            ok = false;
        }
    };
    load(initLicense, "st_face_init_license");
    load(authInit, "st_auth_init");
    load(authDeinit, "st_auth_deinit");
    load(authReset, "st_auth_reset");
    load(setFaceOrientation, "st_auth_set_face_orientation");
    load(setImageNumber, "st_auth_set_faceid_image_number");
    load(authEnroll, "st_auth_enroll");
    load(authUnlock, "st_auth_unlock");
    load(deleteFace, "st_auth_delete_face");
    if (ok) mLib = lib;
    return ok;
}

bool Engine::init() {
    if (mInitialized) return true;
    if (!loadSymbols()) return false;

    mInitialized = withStockCmdline([this] { return initLocked(); });
    if (!mInitialized) deinit();
    return mInitialized;
}

bool Engine::initLocked() {
    std::string dex;
    if (!readEntry(kDexEntry, &dex)) {
        LOG(ERROR) << "Failed to read " << kDexEntry << " from " << kResources;
        return false;
    }
    std::optional<std::string> license = findLicense(dex);
    if (!license) {
        LOG(ERROR) << "No st_auth license in " << kDexEntry;
        return false;
    }

    int ret = initLicense(license->c_str());
    if (ret != 0) {
        LOG(ERROR) << "License rejected: " << ret;
        return false;
    }

    ret = authInit(kTemplateDir, 0);
    if (ret != 0) {
        LOG(ERROR) << "Failed to initialize st_auth: " << ret;
        return false;
    }
    return true;
}

void Engine::deinit() {
    if (mLib) authDeinit();
    mInitialized = false;
}

std::optional<Error> Engine::beginEnroll(int sensorOrientation) {
    mAccepted = 0;
    authReset();

    int ret;
    if ((ret = setImageNumber(kEnrollFrames)) != 0 ||
        (ret = setFaceOrientation(faceOrientation(sensorOrientation))) != 0) {
        LOG(ERROR) << "Failed to configure enrollment: " << ret;
        return Error::UNABLE_TO_PROCESS;
    }
    return std::nullopt;
}

Engine::Result Engine::enroll(const Frame& frame) {
    st_image_t image = toImage(frame);
    int faceId = -1;
    int status = authEnroll(&image, 0, &faceId);

    Result result{.info = toAcquiredInfo(status)};
    switch (status) {
        case ST_AUTH_OK:
        case ST_AUTH_ENROLL_OK:
            if (faceId < 0) {
                LOG(ERROR) << "Enrollment finished without a face id";
                result.error = Error::UNABLE_TO_PROCESS;
                break;
            }
            result.remaining = 0;
            result.done = true;
            result.faceId = faceId;
            break;
        case ST_AUTH_ENROLL_KEEP:
            result.remaining = std::max(kEnrollFrames - ++mAccepted, 1);
            break;
        case ST_E_TEMPLATE_UPPER_LIMIT:
            result.error = Error::NO_SPACE;
            break;
        case ST_E_HANDLE:
        case ST_E_TEMPLATE_DAMAGED:
            LOG(ERROR) << "Enrollment failed: " << status;
            result.error = Error::UNABLE_TO_PROCESS;
            break;
    }
    return result;
}

std::optional<Error> Engine::beginAuthenticate(int sensorOrientation, bool requireAttention,
                                               int faceId) {
    mConfig = requireAttention ? 0 : ST_AUTH_CLOSE_EYE_STATUS;
    mFaceId = faceId;
    authReset();
    if (int ret = setFaceOrientation(faceOrientation(sensorOrientation)); ret != 0) {
        LOG(ERROR) << "Failed to configure authentication: " << ret;
        return Error::UNABLE_TO_PROCESS;
    }
    return std::nullopt;
}

Engine::Result Engine::authenticate(const Frame& frame) {
    st_image_t image = toImage(frame);
    // Restrict the search to the current user's template.
    int status = authUnlock(&image, mConfig, &mFaceId, 1);

    Result result{.info = toAcquiredInfo(status)};
    switch (status) {
        case ST_AUTH_UNLOCK_OK:
            result.done = true;
            [[fallthrough]];
        case ST_AUTH_UNLOCK_FAILED:
        case ST_AUTH_HACKNESS_FAILED:
            result.compared = true;
            break;
        case ST_E_HANDLE:
            result.error = Error::HW_UNAVAILABLE;
            break;
        case ST_E_TEMPLATE_DAMAGED:
        case ST_AUTH_TEMPLATE_NOT_EXIST:
        case ST_AUTH_TEMPLATE_NO_FACE:
            LOG(ERROR) << "Template unusable: " << status;
            result.error = Error::REENROLL_REQUIRED;
            break;
    }
    return result;
}

bool Engine::removeFace(int faceId) {
    if (!init()) return false;

    authReset();
    int ret = deleteFace(faceId);
    if (ret != 0 && ret != ST_E_DELETE_ID_NOT_EXIST && ret != ST_AUTH_TEMPLATE_NOT_EXIST &&
        ret != ST_AUTH_TEMPLATE_NO_FACE) {
        LOG(ERROR) << "Failed to delete face " << faceId << ": " << ret;
        return false;
    }
    return true;
}

}  // namespace st

namespace mg {

using FaceShape = std::array<Point, 84>;

class LivenessCheck {
  public:
    bool accept(bool live, bool matched) {
        // The stock score starts at one. Count half points to avoid rounding.
        if (!live) {
            ++mScore;
            return false;
        }
        if (!matched) return false;
        mScore -= 2;
        return mScore < 1;
    }

  private:
    int mScore = 2;
};

class Engine final : public FaceBackend {
  public:
    explicit Engine(const Recognizer& recognizer, const std::string& directory);
    ~Engine() override;
    bool init() override;
    void setUser(int user) override;
    void cancel() override;
    std::optional<Error> beginEnroll(int angle) override;
    Result enroll(const Frame& frame) override;
    std::optional<Error> beginAuthenticate(int angle, bool attention, int id) override;
    Result authenticate(const Frame& frame) override;
    bool endAuthenticate() override;
    bool removeFace(int id) override;

  private:
    enum class Operation { Idle, Enroll, Authenticate };
    Result process(const Frame& frame);
    void resetSamples();
    const Recognizer& mRecognizer;
    TemplateStore mStore;
    Operation mOp = Operation::Idle;
    EyeCheck mEyes;
    LivenessCheck mLiveness;
    Embedding mSecond{};
    std::array<FaceShape, 2> mShapes{};
    int mSamples = 0;
    std::chrono::steady_clock::time_point mEnrollAfter{};
    std::chrono::steady_clock::time_point mRetryUntil{};
    int mUser = -1;
    int mAngle = 0;
    Embedding mReference{};
};

namespace {

using Values = std::vector<float>;

// CPU capacities describe the hardware. The caller's allowed set can change between frames.
cpu_set_t performanceCpus() {
    cpu_set_t cpus{};
    const int n = get_nprocs_conf();
    if (n < 2 || n > CPU_SETSIZE) return cpus;
    int best = 0;
    for (int cpu = 0; cpu < n; ++cpu) {
        char path[80];
        std::snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpu_capacity", cpu);
        auto* file = std::fopen(path, "re");
        if (!file) return {};
        int capacity = 0;
        const bool valid = std::fscanf(file, "%d", &capacity) == 1;
        std::fclose(file);
        if (!valid || capacity <= 0) return {};
        if (capacity > best) {
            best = capacity;
            CPU_ZERO(&cpus);
        }
        if (capacity == best) CPU_SET(cpu, &cpus);
    }
    return cpus;
}

class ScopedInferenceCpus {
  public:
    ScopedInferenceCpus() {
        static const cpu_set_t fast = performanceCpus();
        if (sched_getaffinity(0, sizeof(mSaved), &mSaved)) return;
        cpu_set_t preferred{};
        CPU_AND(&preferred, &mSaved, &fast);
        const int count = CPU_COUNT(&preferred);
        if (count < 2) return;
        if (!CPU_EQUAL(&mSaved, &preferred)) {
            if (sched_setaffinity(0, sizeof(preferred), &preferred)) return;
            mRestore = true;
        }
        mCount = count;
    }

    ~ScopedInferenceCpus() {
        if (mRestore && sched_setaffinity(0, sizeof(mSaved), &mSaved))
            LOG(WARNING) << "Unable to restore face inference CPU affinity";
    }

    ScopedInferenceCpus(const ScopedInferenceCpus&) = delete;
    ScopedInferenceCpus& operator=(const ScopedInferenceCpus&) = delete;
    int count() const { return mCount; }

  private:
    cpu_set_t mSaved{};
    bool mRestore = false;
    int mCount = 1;
};

// Join before returning so the worker can borrow frame data from the caller.
template <typename Main, typename Worker>
void runTogether(Main main, Worker worker) {
    auto start = [](void* arg) -> void* {
        (*static_cast<Worker*>(arg))();
        return nullptr;
    };
    pthread_t thread;
    if (pthread_create(&thread, nullptr, start, &worker) != 0) {
        main();
        worker();
        return;
    }
    main();
    if (pthread_join(thread, nullptr) != 0) LOG(FATAL) << "Cannot join face inference worker";
}

int product(const Shape& shape, int first = 0) {
    return std::accumulate(shape.begin() + first, shape.end(), 1, std::multiplies<int>());
}

int broadcastIndex(int pos, const Shape& shape, const Shape& target) {
    if (shape == target) return pos;
    int offset = 0, step = 1;
    for (int d = 3; d >= 0; --d) {
        if (shape[d] > 1) offset += (pos % target[d]) * step;
        step *= shape[d];
        pos /= target[d];
    }
    return offset;
}

bool elementwise(const Node* plan, const Node& n, const Values* const args[], Values& dst) {
    // Run the common activation and normalization layers over contiguous spans.
    const auto& first = plan[n.inputs[0]].shape;
    if (n.arity == 1 && first == n.shape) {
        const auto& src = *args[0];
        switch (n.p[0]) {
            case 0:
                for (size_t i = 0; i < dst.size(); ++i) dst[i] = std::max(src[i], 0.f);
                return true;
            case 8:
                for (size_t i = 0; i < dst.size(); ++i) dst[i] = std::floor(src[i]);
                return true;
            case 11:
                for (size_t i = 0; i < dst.size(); ++i) dst[i] = -src[i];
                return true;
            case 40:
                for (size_t i = 0; i < dst.size(); ++i) {
                    const float sq = src[i] * src[i];
                    dst[i] = src[i] * (27 + sq) / (27 + 9 * sq);
                }
                return true;
        }
    }
    if (n.arity == 2) {
        auto binary = [&](auto op) {
            const auto& second = plan[n.inputs[1]].shape;
            if (first == n.shape && second == n.shape) {
                std::transform(args[0]->begin(), args[0]->end(), args[1]->begin(), dst.begin(), op);
                return true;
            }
            // Biases and scale factors may appear on either side of the operation.
            const int data = first == n.shape ? 0 : 1;
            const auto& other = data == 0 ? second : first;
            const auto& factors = *args[1 - data];
            const bool scalar = factors.size() == 1;
            const bool channel = other[1] == n.shape[1] && other[2] == 1 && other[3] == 1 &&
                                 (other[0] == 1 || other[0] == n.shape[0]);
            if (plan[n.inputs[data]].shape == n.shape && (scalar || channel)) {
                const size_t span = scalar ? dst.size() : n.shape[2] * n.shape[3];
                for (size_t i = 0; i < dst.size() / span; ++i) {
                    const float v = factors[i % factors.size()];
                    const float* src = args[data]->data() + i * span;
                    float* out = dst.data() + i * span;
                    for (size_t j = 0; j < span; ++j)
                        out[j] = data == 0 ? op(src[j], v) : op(v, src[j]);
                }
                return true;
            }
            for (int i = 0; i < int(dst.size()); ++i) {
                dst[i] = op((*args[0])[broadcastIndex(i, first, n.shape)],
                            (*args[1])[broadcastIndex(i, second, n.shape)]);
            }
            return true;
        };
        switch (n.p[0]) {
            case 16:
                return binary(std::plus<float>());
            case 18:
                return binary([](float x, float y) { return std::max(x, y); });
            case 19:
                return binary([](float x, float y) { return std::min(x, y); });
            case 21:
                return binary(std::multiplies<float>());
            case 22:
                if (first == n.shape && args[1]->size() == 1 && args[1]->front() == 2.f) {
                    const auto& src = *args[0];
                    for (size_t i = 0; i < dst.size(); ++i) dst[i] = src[i] * src[i];
                    return true;
                }
                return binary([](float x, float y) { return std::pow(x, y); });
            case 24:
                return binary(std::minus<float>());
            case 27:
                return binary(std::divides<float>());
            case 37:
                return binary([](float x, float y) { return std::max(x + y, 0.f); });
        }
    }
    // Apply per-channel scale and bias without indexing each broadcast element.
    if (n.arity == 3 && n.p[0] == 35 && plan[n.inputs[1]].shape == n.shape &&
        first == plan[n.inputs[2]].shape && first[0] == 1 && first[2] == 1 && first[3] == 1 &&
        (first[1] == 1 || first[1] == n.shape[1])) {
        const size_t span = first[1] == 1 ? dst.size() : n.shape[2] * n.shape[3];
        for (size_t i = 0; i < dst.size() / span; ++i) {
            const size_t channel = i % first[1];
            const float scale = (*args[0])[channel], bias = (*args[2])[channel];
            const auto* src = args[1]->data() + i * span;
            float* out = dst.data() + i * span;
            for (size_t j = 0; j < span; ++j) out[j] = scale * src[j] + bias;
        }
        return true;
    }
    for (int i = 0; i < int(dst.size()); ++i) {
        float v[4]{};
        for (int j = 0; j < n.arity; ++j) {
            v[j] = (*args[j])[broadcastIndex(i, plan[n.inputs[j]].shape, n.shape)];
        }
        switch (n.p[0]) {
            case 0:
                dst[i] = std::max(v[0], 0.f);
                break;
            case 6:
                dst[i] = std::exp(v[0]);
                break;
            case 8:
                dst[i] = std::floor(v[0]);
                break;
            case 11:
                dst[i] = -v[0];
                break;
            case 12:
            case 38:
                dst[i] = 1.f / (1.f + std::exp(-(v[0] + v[1])));
                break;
            case 17:
                dst[i] = std::floor(v[0] / v[1]);
                break;
            case 29:
                dst[i] = v[0] < v[1];
                break;
            case 30:
                dst[i] = v[0] <= v[1];
                break;
            case 36:
                dst[i] = v[0] * v[1] + v[2] * v[3];
                break;
            case 35:
                dst[i] = v[0] * v[1] + v[2];
                break;
            case 39:
                dst[i] = std::tanh(v[0] + v[1]);
                break;
            case 40: {
                float sq = v[0] * v[0];
                dst[i] = v[0] * (27 + sq) / (27 + 9 * sq);
                break;
            }
            default:
                return false;
        }
    }
    return true;
}

// Constant strides let the compiler vectorize sampled rows without reordering the sums.
template <int Stride = 1>
static void accumulatePlane(float* __restrict out, const float* src, int size, float weight) {
    for (int i = 0; i < size; ++i) out[i] += weight * src[i * Stride];
}

// Four output channels and five vectors per channel fit in the AArch64 register file.
constexpr int kBlock = 20;

template <int Size = kBlock>
void copyBlock(const float* src, float* dst, int count) {
    // A fixed-size copy avoids calling memcpy for every channel of a full tile.
    if (count == Size)
        std::copy_n(src, Size, dst);
    else
        std::copy_n(src, count, dst);
}

#if defined(__aarch64__)
using Accumulators = float32x4_t[4][kBlock / 4];

// Each lane contributes one input channel, in the same order as the scalar loop.
template <int Lane>
inline void accumulateChannel(Accumulators& sums, const float* row, const float32x4_t* weights) {
    for (int i = 0; i < kBlock / 4; ++i) {
        const auto pixels = vld1q_f32(row + i * 4);
        for (int k = 0; k < 4; ++k) {
            sums[k][i] = vfmaq_laneq_f32(sums[k][i], pixels, weights[k], Lane);
        }
    }
}
#endif

// Keep one spatial block in cache while computing all output channels.
void convolveBlocks(const float* src, const float* weights, float* dst, int plane, int inputs,
                    int outputs, int pitch) {
    Values block(inputs * kBlock);
    for (int start = 0; start < plane; start += kBlock) {
        const int count = std::min(kBlock, plane - start);
        for (int ic = 0; ic < inputs; ++ic) {
            copyBlock(src + ic * plane + start, block.data() + ic * kBlock, count);
        }
        for (int first = 0; first < outputs; first += 4) {
            // Overlap the last group if fewer than four output channels remain.
            const int oc = std::min(first, outputs - 4);
            const float* w = weights + oc * inputs;
#if defined(__aarch64__)
            Accumulators acc{};
            int channel = 0;
            for (; channel + 4 <= inputs; channel += 4) {
                float32x4_t kernel[4];
                for (int k = 0; k < 4; ++k) kernel[k] = vld1q_f32(w + k * inputs + channel);
                const float* row = block.data() + channel * kBlock;
                accumulateChannel<0>(acc, row, kernel);
                accumulateChannel<1>(acc, row + kBlock, kernel);
                accumulateChannel<2>(acc, row + 2 * kBlock, kernel);
                accumulateChannel<3>(acc, row + 3 * kBlock, kernel);
            }
            for (; channel < inputs; ++channel) {
                const float* row = block.data() + channel * kBlock;
                for (int i = 0; i < kBlock / 4; ++i) {
                    auto pixels = vld1q_f32(row + i * 4);
                    for (int k = 0; k < 4; ++k)
                        acc[k][i] = vfmaq_n_f32(acc[k][i], pixels, w[k * inputs + channel]);
                }
            }
            for (int k = 0; k < 4; ++k) {
                float* out = dst + (oc + k) * pitch + start;
                if (count == kBlock) {
                    for (int i = 0; i < kBlock / 4; ++i) vst1q_f32(out + i * 4, acc[k][i]);
                } else {
                    std::memcpy(out, acc[k], count * sizeof(float));
                }
            }
#else
            float sums[4][kBlock]{};
            for (int ic = 0; ic < inputs; ++ic) {
                const float* row = block.data() + ic * kBlock;
                for (int i = 0; i < kBlock; ++i) {
                    sums[0][i] += w[ic] * row[i];
                    sums[1][i] += w[inputs + ic] * row[i];
                    sums[2][i] += w[2 * inputs + ic] * row[i];
                    sums[3][i] += w[3 * inputs + ic] * row[i];
                }
            }
            for (int k = 0; k < 4; ++k) {
                copyBlock(sums[k], dst + (oc + k) * pitch + start, count);
            }
#endif
        }
    }
}

static void accumulateRow(float* __restrict out, const float* src, int width, const float* k) {
    out[0] += k[1] * src[0];
    out[0] += k[2] * src[1];
    for (int x = 1; x < width - 1; ++x) {
        float value = out[x];
        value += k[0] * src[x - 1];
        value += k[1] * src[x];
        value += k[2] * src[x + 1];
        out[x] = value;
    }
    out[width - 1] += k[0] * src[width - 2];
    out[width - 1] += k[1] * src[width - 1];
}

// Pack spatial offsets into contiguous rows to vectorize small feature maps
// without changing the accumulation order.
template <int Width>
void convolveSquare(const float* src, const float* weights, float* dst, int inputs, int outputs) {
    const int plane = Width * Width;
    Values patches(inputs * 9 * plane);
    for (int ic = 0; ic < inputs; ++ic) {
        for (int ky = 0; ky < 3; ++ky) {
            for (int kx = 0; kx < 3; ++kx) {
                float* p = patches.data() + (ic * 9 + ky * 3 + kx) * plane;
                for (int y = ky == 0; y < Width - (ky == 2); ++y) {
                    const float* row = src + ic * plane + (y + ky - 1) * Width;
                    if (kx == 1) {
                        std::copy_n(row, Width, p + y * Width);
                    } else {
                        std::copy_n(row + (kx == 2), Width - 1, p + y * Width + (kx == 0));
                    }
                }
            }
        }
    }
    convolveBlocks(patches.data(), weights, dst, plane, inputs * 9, outputs, plane);
}

// Pack only a strip of sampled rows so the first panorama layer does not need
// a full image-sized matrix of overlapping patches.
template <int Side, int Stride>
void convolveInput(const Values& src, const Values& weights, Values& dst, int batch, int height,
                   int width, int oh, int ow, int outputs) {
    const int channels = src.size() / (batch * height * width);
    const int inputs = channels * Side * Side;
    const int tileRows = std::clamp(1024 / ow, 1, oh);
    Values patches(inputs * tileRows * ow);
    for (int b = 0; b < batch; ++b) {
        for (int start = 0; start < oh; start += tileRows) {
            const int rows = std::min(oh - start, tileRows);
            std::fill_n(patches.begin(), inputs * rows * ow, 0.f);
            for (int i = 0; i < inputs; ++i) {
                const int ic = i / (Side * Side);
                const int dy = i / Side % Side - Side / 2;
                const int dx = i % Side - Side / 2;
                const int first = std::max(0, (Stride - 1 - dx) / Stride);
                const int last = std::min(ow, (width + Stride - 1 - dx) / Stride);
                for (int y = 0; y < rows; ++y) {
                    const int sy = (start + y) * Stride + dy;
                    if (sy < 0 || sy >= height) continue;
                    const float* row = src.data() + ((b * channels + ic) * height + sy) * width;
                    float* patch = patches.data() + (i * rows + y) * ow;
                    for (int x = first; x < last; ++x) patch[x] = row[Stride * x + dx];
                }
            }
            float* out = dst.data() + (b * outputs * oh + start) * ow;
            convolveBlocks(patches.data(), weights.data(), out, rows * ow, inputs, outputs,
                           oh * ow);
        }
    }
}

#if defined(__aarch64__)
// The panorama model stores 1x1 filters as consecutive output channels.
// Pack eight weights per input channel so a tile uses two vector loads per side.
constexpr int kPointwiseBlock = 8;

constexpr bool usePackedPointwise(const Shape& shape) {
    return shape[2] == 1 && shape[3] == 1 && shape[0] % kPointwiseBlock == 0;
}

// Each packed tile must stay inside one group and cover consecutive pixels.
static_assert([] {
    for (const auto& node : kPanorama) {
        if (node.op != Op::Convolution || !usePackedPointwise(kPanorama[node.inputs[1]].shape))
            continue;
        const int groups = std::max(1, node.p[4]);
        if (node.p[0] || node.p[1] || node.p[2] != 1 || node.p[3] != 1 ||
            node.shape[1] % (groups * kPointwiseBlock))
            return false;
    }
    return true;
}());

void convolvePointwise(const float* src, const float* weights, float* dst, int plane, int inputs,
                       int outputs) {
    constexpr int tile = kPointwiseBlock;
    Values block(inputs * tile);
    for (int start = 0; start < plane; start += tile) {
        const int count = std::min(tile, plane - start);
        for (int ic = 0; ic < inputs; ++ic) {
            copyBlock<tile>(src + ic * plane + start, block.data() + ic * tile, count);
        }
        for (int oc = 0; oc < outputs; oc += tile) {
            float32x4_t sums[tile][tile / 4]{};
            const float* w = weights + oc * inputs;
            const float* row = block.data();
            for (int ic = 0; ic < inputs; ++ic, row += tile, w += tile) {
                for (int i = 0; i < tile / 4; ++i) {
                    const auto pixels = vld1q_f32(row + i * 4);
                    for (int k = 0; k < tile; k += 4) {
                        const auto v = vld1q_f32(w + k);
                        sums[k][i] = vfmaq_laneq_f32(sums[k][i], pixels, v, 0);
                        sums[k + 1][i] = vfmaq_laneq_f32(sums[k + 1][i], pixels, v, 1);
                        sums[k + 2][i] = vfmaq_laneq_f32(sums[k + 2][i], pixels, v, 2);
                        sums[k + 3][i] = vfmaq_laneq_f32(sums[k + 3][i], pixels, v, 3);
                    }
                }
            }
            for (int k = 0; k < tile; ++k) {
                float* out = dst + (oc + k) * plane + start;
                if (count == tile)
                    std::memcpy(out, sums[k], tile * sizeof(float));
                else
                    std::memcpy(out, sums[k], count * sizeof(float));
            }
        }
    }
}
#endif

// The detector uses 5x5 depthwise filters. A padded plane keeps the reduction
// order fixed and removes the edge checks from the inner loop.
template <int Stride>
void depthwise5(const Values& src, const Values& weights, Values& dst, int batch, int channels,
                int height, int width, int oh, int ow) {
    const int pitch = width + 4;
    Values padded((height + 4) * pitch);
    for (int p = 0; p < batch * channels; ++p) {
        const float* in = src.data() + p * height * width;
        const float* kernel = weights.data() + p % channels * 25;
        for (int y = 0; y < height; ++y) {
            std::copy_n(in + y * width, width, padded.data() + (y + 2) * pitch + 2);
        }
        for (int y = 0; y < oh; ++y) {
            const float* row = padded.data() + y * Stride * pitch;
            float* out = dst.data() + (p * oh + y) * ow;
            for (int x = 0; x < ow; ++x) {
                float sum = 0;
                for (int ky = 0; ky < 5; ++ky)
                    for (int kx = 0; kx < 5; ++kx)
                        sum += row[ky * pitch + Stride * x + kx] * kernel[ky * 5 + kx];
                out[x] = sum;
            }
        }
    }
}

void convolution(const Node* plan, const Node& n, const Values& src, const Values& weights,
                 Values& dst) {
    auto [batch, channels, height, width] = plan[n.inputs[0]].shape;
    auto [outChannels, inChannels, kh, kw] = plan[n.inputs[1]].shape;
    const int oh = n.shape[2], ow = n.shape[3];
    if (inChannels == 1 && n.p[4] == channels && outChannels == channels && kh == 5 && kw == 5 &&
        n.p[0] == 2 && n.p[1] == 2 && n.p[2] == n.p[3]) {
        if (n.p[2] == 1)
            return depthwise5<1>(src, weights, dst, batch, channels, height, width, oh, ow);
        if (n.p[2] == 2)
            return depthwise5<2>(src, weights, dst, batch, channels, height, width, oh, ow);
    }
    // Pack strided inputs from the feature, landmark and visibility models.
    if (channels == inChannels && outChannels >= 4 && n.p[2] == n.p[3] && kh == kw &&
        n.p[0] == kh / 2 && n.p[1] == kw / 2) {
        if (kh == 5 && n.p[2] == 2)
            return convolveInput<5, 2>(src, weights, dst, batch, height, width, oh, ow,
                                       outChannels);
        if (kh == 3 && n.p[2] == 2)
            return convolveInput<3, 2>(src, weights, dst, batch, height, width, oh, ow,
                                       outChannels);
        if (kh == 3 && n.p[2] == 4)
            return convolveInput<3, 4>(src, weights, dst, batch, height, width, oh, ow,
                                       outChannels);
    }
    if (n.p[2] == 1 && n.p[3] == 1 && height == oh && width == ow &&
        ((kh == 1 && kw == 1 && !n.p[0] && !n.p[1]) ||
         (kh == 3 && kw == 3 && n.p[0] == 1 && n.p[1] == 1 && width >= 2))) {
        const int plane = height * width;
        const int groups = std::max(1, n.p[4]);
        const int perGroup = outChannels / groups;
        if (kh == 1 && channels == inChannels * groups && perGroup >= 4) {
            for (int b = 0; b < batch; ++b) {
                for (int g = 0; g < groups; ++g) {
                    const float* in = src.data() + (b * channels + g * inChannels) * plane;
                    const float* w = weights.data() + g * perGroup * inChannels;
                    float* out = dst.data() + (b * outChannels + g * perGroup) * plane;
#if defined(__aarch64__)
                    if (plan == kPanorama && usePackedPointwise(plan[n.inputs[1]].shape)) {
                        convolvePointwise(in, w, out, plane, inChannels, perGroup);
                        continue;
                    }
#endif
                    convolveBlocks(in, w, out, plane, inChannels, perGroup, plane);
                }
            }
            return;
        }
        if (kh == 3 && height == width && channels == inChannels && outChannels >= 4 &&
            (width == 7 || width == 14 || width == 28) && plan == kPlan) {
            const auto run = width == 7    ? convolveSquare<7>
                             : width == 14 ? convolveSquare<14>
                                           : convolveSquare<28>;
            for (int b = 0; b < batch; ++b)
                run(src.data() + b * channels * plane, weights.data(),
                    dst.data() + b * outChannels * plane, inChannels, outChannels);
            return;
        }
        for (int b = 0; b < batch; ++b) {
            for (int oc = 0; oc < outChannels; ++oc) {
                float* out = dst.data() + (b * outChannels + oc) * plane;
                for (int ic = 0; ic < inChannels; ++ic) {
                    int channel = (oc / perGroup) * inChannels + ic;
                    const float* input = src.data() + (b * channels + channel) * plane;
                    const float* k = weights.data() + (oc * inChannels + ic) * kh * kw;
                    if (kh == 1) {
                        accumulatePlane(out, input, plane, k[0]);
                        continue;
                    }
                    for (int ky = 0; ky < 3; ++ky) {
                        int first = ky == 0 ? 1 : 0;
                        int end = ky == 2 ? height - 1 : height;
                        for (int y = first; y < end; ++y)
                            accumulateRow(out + y * width, input + (y + ky - 1) * width, width,
                                          k + ky * 3);
                    }
                }
            }
        }
        return;
    }
    for (int b = 0; b < batch; ++b)
        for (int oc = 0; oc < outChannels; ++oc)
            for (int ic = 0; ic < inChannels; ++ic)
                for (int ky = 0; ky < kh; ++ky)
                    for (int kx = 0; kx < kw; ++kx) {
                        float w = weights[((oc * inChannels + ic) * kh + ky) * kw + kx];
                        const int start = std::max(0, (n.p[1] - kx + n.p[3] - 1) / n.p[3]);
                        const int end = std::min(ow, (width + n.p[1] - kx + n.p[3] - 1) / n.p[3]);
                        if (end <= start) continue;
                        for (int y = 0; y < oh; ++y) {
                            int sy = y * n.p[2] + ky - n.p[0];
                            if (sy < 0 || sy >= height) continue;
                            int channel =
                                    ic + (oc / (outChannels / std::max(1, n.p[4]))) * inChannels;
                            int row = ((b * channels + channel) * height + sy) * width;
                            int out = ((b * outChannels + oc) * oh + y) * ow;
                            const int col = start * n.p[3] + kx - n.p[1];
                            const float* input = src.data() + row + col;
                            float* result = dst.data() + out + start;
                            if (n.p[3] == 2)
                                accumulatePlane<2>(result, input, end - start, w);
                            else if (n.p[3] == 1)
                                accumulatePlane(result, input, end - start, w);
                            else {
                                for (int x = 0; x < end - start; ++x)
                                    result[x] += w * input[x * n.p[3]];
                            }
                        }
                    }
}

void pooling(const Node* plan, const Node& n, const Values& src, Values& dst) {
    auto [batch, channels, ih, iw] = plan[n.inputs[0]].shape;
    const int oh = n.shape[2], ow = n.shape[3];
    // Specialize the two stride-two windows used by the feature and panorama models.
    if (!n.p[1] && !n.p[2] && n.p[3] == 2 && n.p[4] == 2 && n.p[5] == 2 && n.p[6] == 2 &&
        ih == 2 * oh && iw == 2 * ow) {
        for (int y = 0; y < batch * channels * oh; ++y) {
            const float* row = src.data() + y * 2 * iw;
            float* out = dst.data() + y * ow;
            if (n.p[0]) {
                for (int x = 0; x < ow; ++x)
                    out[x] = (row[2 * x] + row[2 * x + 1] + row[iw + 2 * x] + row[iw + 2 * x + 1]) *
                             .25f;
            } else {
                for (int x = 0; x < ow; ++x)
                    out[x] = std::max(std::max(row[2 * x], row[2 * x + 1]),
                                      std::max(row[iw + 2 * x], row[iw + 2 * x + 1]));
            }
        }
        return;
    }
    if (!n.p[0] && n.p[1] == 1 && n.p[2] == 1 && n.p[3] == 2 && n.p[4] == 2 && n.p[5] == 3 &&
        n.p[6] == 3 && ih == 2 * oh && iw == 2 * ow) {
        for (int p = 0; p < batch * channels; ++p) {
            for (int y = 0; y < oh; y++) {
                const float* a = src.data() + (p * ih + 2 * y) * iw;
                const float* b = y ? a - iw : a;
                const float* c = a + iw;
                auto col = [&](int i) { return std::max(std::max(b[i], a[i]), c[i]); };
                float* out = dst.data() + (p * oh + y) * ow;
                out[0] = std::max(col(0), col(1));
                for (int x = 1; x < ow; x++)
                    out[x] = std::max(std::max(col(2 * x - 1), col(2 * x)), col(2 * x + 1));
            }
        }
        return;
    }
    for (int plane = 0; plane < batch * channels; ++plane)
        for (int y = 0; y < oh; ++y)
            for (int x = 0; x < ow; ++x) {
                float accum = n.p[0] ? 0.f : -std::numeric_limits<float>::infinity();
                for (int ky = 0; ky < n.p[5]; ++ky)
                    for (int kx = 0; kx < n.p[6]; ++kx) {
                        int sy = y * n.p[3] + ky - n.p[1], sx = x * n.p[4] + kx - n.p[2];
                        if (sy < 0 || sy >= ih || sx < 0 || sx >= iw) continue;
                        float v = src[(plane * ih + sy) * iw + sx];
                        accum = n.p[0] ? accum + v : std::max(accum, v);
                    }
                dst[(plane * oh + y) * ow + x] = n.p[0] ? accum / (n.p[5] * n.p[6]) : accum;
            }
}

bool warp(const Node* plan, const Node& n, const Values& src, const Values& matrices, Values& dst) {
    auto [batch, channels, ih, iw] = plan[n.inputs[0]].shape;
    int oh = n.shape[2], ow = n.shape[3];
    for (int b = 0; b < batch; ++b) {
        const float* m = matrices.data() + b * 9;
        for (int y = 0; y < oh; ++y)
            for (int x = 0; x < ow; ++x) {
                float denom = m[6] * x + m[7] * y + m[8];
                float px = (m[0] * x + m[1] * y + m[2]) / denom;
                float py = (m[3] * x + m[4] * y + m[5]) / denom;
                if (!std::isfinite(px) || !std::isfinite(py)) return false;
                px = std::clamp(px, 0.f, float(iw - 1));
                py = std::clamp(py, 0.f, float(ih - 1));
                int ix = int(px), iy = int(py), jx = std::min(ix + 1, iw - 1);
                int jy = std::min(iy + 1, ih - 1);
                float dx = px - ix, dy = py - iy;
                for (int c = 0; c < channels; ++c) {
                    const float* p = src.data() + (b * channels + c) * ih * iw;
                    float top = p[iy * iw + ix] * (1 - dx) + p[iy * iw + jx] * dx;
                    float bottom = p[jy * iw + ix] * (1 - dx) + p[jy * iw + jx] * dx;
                    dst[((b * channels + c) * oh + y) * ow + x] = top * (1 - dy) + bottom * dy;
                }
            }
    }
    return true;
}

bool evaluate(const Node* plan, const Node& n, const Values* const arg[], Values& dst) {
    const Values& a = *arg[0];
    const Shape& s = plan[n.inputs[0]].shape;
    const int opAxis = n.p[0];
    switch (n.op) {
        case Op::Elemwise:
            return elementwise(plan, n, arg, dst);
        case Op::WarpPerspective:
            return warp(plan, n, a, *arg[1], dst);
        case Op::Convolution:
            convolution(plan, n, a, *arg[1], dst);
            break;
        case Op::Pooling:
            pooling(plan, n, a, dst);
            break;
        case Op::View:
            dst = a;
            break;
        case Op::Dimensions:
            std::copy_n(n.p, dst.size(), dst.begin());
            break;
        case Op::Broadcast:
            for (int i = 0; i < int(dst.size()); ++i) dst[i] = a[broadcastIndex(i, s, n.shape)];
            break;
        case Op::Matmul: {
            const int rows = s[2], inner = s[3], cols = n.shape[3];
            for (int b = 0; b < s[0] * s[1]; ++b)
                for (int r = 0; r < rows; ++r)
                    for (int k = 0; k < inner; ++k)
                        for (int c = 0; c < cols; ++c)
                            dst[(b * rows + r) * cols + c] += a[(b * rows + r) * inner + k] *
                                                              (*arg[1])[(b * inner + k) * cols + c];
            break;
        }
        case Op::Concat: {
            int offset = 0;
            const int span = product(n.shape, opAxis);
            for (int j = 0; j < n.arity; ++j) {
                int chunk = product(plan[n.inputs[j]].shape, opAxis);
                for (int i = 0; i < int(dst.size()) / span; ++i)
                    std::copy_n(arg[j]->data() + i * chunk, chunk, dst.data() + i * span + offset);
                offset += chunk;
            }
            break;
        }
        case Op::Subtensor: {
            int inner = product(s, opAxis + 1), span = s[opAxis] * inner;
            int chunk = n.p[2] ? inner : n.shape[opAxis] * inner;
            float bound = (*arg[1])[0];
            if (!(bound >= 0 && bound <= s[opAxis])) return false;
            int start = n.p[1] ? int(bound) * inner : 0;
            if (start + chunk > span) return false;
            for (int i = 0; i < int(dst.size()) / chunk; ++i)
                std::copy_n(a.data() + i * span + start, chunk, dst.data() + i * chunk);
            break;
        }
        case Op::Reduce: {
            int inner = product(s, opAxis + 1), span = inner * s[opAxis];
            if (n.p[1] == 4)
                std::fill(dst.begin(), dst.end(), -std::numeric_limits<float>::infinity());
            for (int pos = 0; pos < int(a.size()); pos += span) {
                float* out = dst.data() + (pos / span) * inner;
                for (int row = pos; row < pos + span; row += inner) {
                    for (int j = 0; j < inner; ++j) {
                        float v = a[row + j];
                        if (n.p[1] == 4)
                            out[j] = std::max(out[j], v);
                        else
                            out[j] += n.p[1] ? v * v : v;
                    }
                }
            }
            break;
        }
        case Op::Dimshuffle: {
            const int batch = n.p[0], rows = n.p[1], cols = n.p[2], step = n.p[3];
            for (int b = 0; b < batch; ++b)
                for (int i = 0; i < rows; ++i)
                    for (int j = 0; j < cols; ++j)
                        std::copy_n(a.data() + ((b * rows + i) * cols + j) * step, step,
                                    dst.data() + ((b * cols + j) * rows + i) * step);
            break;
        }
        case Op::SetSubtensor: {
            const float x = arg[2]->front(), y = arg[3]->front();
            if (a.size() != 9 || !(x >= 0 && x < 3 && y >= 0 && y < 3)) return false;
            dst = a;
            dst[int(y) * 3 + int(x)] = arg[1]->front();
            break;
        }
        case Op::IndexingMultiAxisVec: {
            size_t pos = 0;
            for (float index : *arg[1]) {
                if (!(index >= 0 && index < s[2])) return false;
                std::copy_n(a.data() + int(index) * opAxis, opAxis, dst.data() + pos);
                pos += opAxis;
            }
            break;
        }
        default:
            return false;
    }
    return true;
}

// Reuse the largest released tensors within a single graph invocation.
class TensorCache {
  public:
    void resize(Values& dst, size_t size, Op op) {
        if (size >= kMinSize && dst.empty()) {
            Values* best = nullptr;
            for (auto& v : mSlots) {
                if (v.capacity() >= size && (!best || v.capacity() < best->capacity())) best = &v;
            }
            if (best) {
                best->swap(dst);
                // These operators accumulate into the output.
                if (op == Op::Convolution || op == Op::Reduce || op == Op::Matmul) dst.clear();
            }
        }
        dst.resize(size);
    }

    void release(Values& value) {
        if (value.capacity() >= kMinSize) {
            auto slot = std::min_element(
                    mSlots.begin(), mSlots.end(),
                    [](const auto& a, const auto& b) { return a.capacity() < b.capacity(); });
            if (value.capacity() > slot->capacity()) slot->swap(value);
        }
        Values().swap(value);
    }

  private:
    static constexpr size_t kMinSize = 4096;
    std::array<Values, 4> mSlots;
};

bool loadConstant(std::string_view graph, const Node& n, Values& dst) {
    size_t offset = n.p[0];
    if (offset > graph.size() || dst.size() > (graph.size() - offset) / 4) return false;
    if (n.op == Op::Floats) {
        std::memcpy(dst.data(), graph.data() + offset, dst.size() * 4);
    } else {
        for (float& v : dst) {
            int32_t word;
            std::memcpy(&word, graph.data() + offset, 4);
            v = static_cast<float>(word);
            offset += 4;
        }
    }
    return true;
}

// Each side processes a pair of crops followed by a single crop. Only the final
// projection reads activations from both sides.
constexpr size_t kSecondPair = 326;
constexpr size_t kFirstSingle = 651;
constexpr size_t kSecondSingle = 951;
constexpr size_t kProjection = 1251;

constexpr bool isConstant(const Node& node) {
    return node.op == Op::Floats || node.op == Op::Ints;
}

static_assert([] {
    auto first = [](size_t i) {
        return i < kSecondPair || (i >= kFirstSingle && i < kSecondSingle);
    };
    for (size_t i = 0; i < kProjection; ++i) {
        const auto& node = kPlan[i];
        for (int j = 0; j < node.arity; ++j) {
            const size_t input = node.inputs[j];
            if (input >= i || (!isConstant(kPlan[input]) && first(input) != first(i))) return false;
        }
    }
    return true;
}());

// Approximate the mobile classifier with ten fraction bits at tensor boundaries.
// Keep accumulation in float.
float panoramaValue(float value) {
    return std::bit_cast<float>(std::bit_cast<uint32_t>(value) & 0xffffe000u);
}

bool execute(std::string_view graph, const Node* plan, size_t count, const Crops* inputs,
             const Values* image, const int* outputs, size_t outputCount,
             std::vector<Values>& result, const Values* constants = nullptr,
             bool parallel = false) {
    std::vector<Values> values(count);
    std::vector<int> users(count);
    auto run = [&](size_t begin, size_t end) {
        TensorCache cache;
        for (size_t i = begin; i < end; ++i) {
            const Node& n = plan[i];
            if (constants && isConstant(n)) continue;
            users[i] = n.users +
                       (std::find(outputs, outputs + outputCount, int(i)) != outputs + outputCount);
            auto& dst = values[i];
            const size_t size = product(n.shape);
            if (isConstant(n)) {
                cache.resize(dst, size, n.op);
                if (!loadConstant(graph, n, dst)) return false;
            } else if (n.op == Op::Host2DeviceCopy) {
                if (image) {
                    if (size != image->size()) return false;
                    dst = *image;
                    continue;
                }
                dst.resize(size);
                const auto& crop = (*inputs)[n.p[0]];
                for (size_t j = 0; j < dst.size(); ++j) dst[j] = crop[j % crop.size()];
            } else {
                const Values* args[9]{};
                // Only reuse a tensor on its last read. An operand that broadcasts
                // may be read again later in the same operation.
                for (int j = 0; j < n.arity; ++j) {
                    const int index = n.inputs[j];
                    if (constants && isConstant(plan[index])) {
                        args[j] = &constants[index];
                        continue;
                    }
                    auto& input = values[index];
                    if (dst.empty() && users[index] == 1 &&
                        ((n.op == Op::View && input.size() == size) ||
                         (n.op == Op::Elemwise && plan[index].shape == n.shape))) {
                        dst = std::move(input);
                        args[j] = &dst;
                    } else {
                        args[j] = &input;
                    }
                }
                cache.resize(dst, size, n.op);
                if (!evaluate(plan, n, args, dst)) return false;
                if (plan == kPanorama &&
                    (n.op == Op::Pooling || (n.op == Op::Elemwise && n.p[0] == 16))) {
                    for (float& v : dst) v = panoramaValue(v);
                }
                for (int j = 0; j < n.arity; ++j) {
                    if (constants && isConstant(plan[n.inputs[j]])) continue;
                    if (--users[n.inputs[j]] == 0) cache.release(values[n.inputs[j]]);
                }
            }
        }
        return true;
    };
    if (parallel && plan == kPlan && count == std::size(kPlan) && constants) {
        bool left = false, right = false;
        runTogether(
                [&] { left = run(0, kSecondPair) && run(kFirstSingle, kSecondSingle); },
                [&] { right = run(kSecondPair, kFirstSingle) && run(kSecondSingle, kProjection); });
        if (!left || !right || !run(kProjection, count)) return false;
    } else if (!run(0, count)) {
        return false;
    }
    for (size_t j = 0; j < outputCount; ++j) {
        auto& value = values[outputs[j]];
        for (float v : value)
            if (!std::isfinite(v)) return false;
        result.push_back(std::move(value));
    }
    return true;
}
}  // namespace

std::optional<std::array<float, 2>> panoramaLogits(std::string_view model, const Values& chw) {
    if (model.size() != 8962771 || chw.size() != 3 * 320 * 256) return std::nullopt;
    constexpr int output = std::size(kPanorama) - 1;
    std::vector<Values> values;
    if (!execute(model, kPanorama, std::size(kPanorama), nullptr, &chw, &output, 1, values) ||
        values[0].size() != 2)
        return std::nullopt;
    return std::array<float, 2>{values[0][0], values[0][1]};
}

std::vector<Values> runDetectorStage(size_t stage, std::string_view graph, const Values& image) {
    const Node* plans[] = {kDense, kRect, kExtend};
    const int* outputs[] = {kDenseOutputs, kRectOutputs, kExtendOutputs};
    const size_t counts[] = {std::size(kDense), std::size(kRect), std::size(kExtend)};
    const size_t sizes[] = {std::size(kDenseOutputs), std::size(kRectOutputs),
                            std::size(kExtendOutputs)};
    std::vector<Values> result;
    if (stage >= 3 || !execute(graph, plans[stage], counts[stage], nullptr, &image, outputs[stage],
                               sizes[stage], result))
        return {};
    return result;
}

std::optional<Embedding> inferVerifiedGraph(const Values* constants, const Crops& inputs,
                                            bool parallel) {
    constexpr int output = std::size(kPlan) - 1;
    std::vector<Values> values;
    if (!execute({}, kPlan, std::size(kPlan), &inputs, nullptr, &output, 1, values, constants,
                 parallel))
        return std::nullopt;
    Embedding out;
    if (values.back().size() != out.size()) return std::nullopt;
    std::copy_n(values.back().begin(), out.size(), out.begin());
    for (float v : out)
        if (!std::isfinite(v)) return std::nullopt;
    return out;
}

namespace {

uint32_t readLe32(std::string_view bytes, size_t offset) {
    uint32_t value = 0;
    for (size_t i = 0; i < 4; ++i) {
        value |= static_cast<uint32_t>(static_cast<uint8_t>(bytes[offset + i])) << (8 * i);
    }
    return value;
}

// Decode the feature section with MegEngine Lite's RC4 variant.
class FeatureStream {
  public:
    explicit FeatureStream(uint64_t seed = 0x272de6aa57433b6aULL) {
        for (size_t n = 0; n < table.size(); ++n) table[n] = static_cast<uint8_t>(n);
        uint8_t index = 0;
        for (size_t n = 0; n < table.size(); ++n) {
            index += table[n] + static_cast<uint8_t>(seed >> ((n % 8) * 8));
            std::swap(table[n], table[index]);
        }
        for (unsigned n = 0; n < 768; ++n) next();
        const unsigned extra = next();
        for (unsigned n = 0; n < extra; ++n) next();
    }

    uint8_t next() {
        const uint8_t a = table[++i];
        j += a;
        const uint8_t b = table[j];
        std::swap(table[i], table[j]);
        const uint8_t c = table[static_cast<uint8_t>((i << 5) | (j >> 3))] +
                          table[static_cast<uint8_t>((j << 5) | (i >> 3))];
        return (table[static_cast<uint8_t>(a + b)] + table[c ^ 0xaa]) ^
               table[static_cast<uint8_t>(j + b)];
    }

  private:
    std::array<uint8_t, 256> table{};
    uint8_t i = 0, j = 0;
};

using Digest = std::array<uint8_t, SHA256_DIGEST_LENGTH>;
bool matchesDigest(std::string_view bytes, const Digest& expected) {
    Digest digest{};
    return SHA256(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(), digest.data()) &&
           digest == expected;
}

struct Proposal {
    float x, y, width, height, score;

    bool overlaps(const Proposal& b) const {
        const float dx = std::min(x + width, b.x + b.width) - std::max(x, b.x);
        const float dy = std::min(y + height, b.y + b.height) - std::max(y, b.y);
        if (dx <= 0 || dy <= 0) return false;
        const float overlap = dx * dy / std::min(width * height, b.width * b.height);
        return overlap >= .4f || overlap > score * b.score;
    }

    void merge(const Proposal& b) {
        const float total = score + b.score;
        const float scale = 1 / total;
        x = (score * x + b.score * b.x) * scale;
        y = (score * y + b.score * b.y) * scale;
        width = (score * width + b.score * b.width) * scale;
        height = (score * height + b.score * b.height) * scale;
        score = total;
    }
};

// The dense graph is fully convolutional. Scale its spatial dimensions
// from the 320-pixel reference plan and leave the shared weights untouched.
bool denseProposals(std::string_view graph, const uint8_t* gray, int width, int height,
                    std::vector<Proposal>& boxes) {
    constexpr int kMaxSide = 640;
    constexpr int kStride = 8;
    // Use native pixels for the 480 x 640 camera stream. Pad to the largest
    // downsampling factor and bound allocations for larger camera streams.
    const int scale = (std::max(width, height) + kMaxSide - 1) / kMaxSide;
    const int w = (width + 32 * scale - 1) / (32 * scale) * 32;
    const int h = (height + 32 * scale - 1) / (32 * scale) * 32;
    Values pixels(w * h, 128);
    for (int y = 0; y * scale < height; ++y) {
        const auto* row = gray + y * scale * width;
        for (int x = 0; x * scale < width; ++x) pixels[y * w + x] = row[x * scale];
    }
    std::vector<Node> plan(std::begin(kDense), std::end(kDense));
    for (auto& n : plan) {
        if (n.op == Op::Floats || n.op == Op::Ints) continue;
        if (n.op == Op::Dimensions && n.shape[3] == 4) {
            const auto& shape = plan[n.inputs[0]].shape;
            std::copy(shape.begin(), shape.end(), n.p);
        } else if (n.op == Op::Dimshuffle && n.p[3] == 1) {
            // The final transpose produces a five-value record per grid cell.
            n.shape = {1, h / kStride, w / kStride, 5};
            n.p[2] = n.shape[1] * n.shape[2];
        } else if (n.shape[2] == n.shape[3] && n.shape[2] >= 10) {
            const int stride = 320 / n.shape[2];
            n.shape[2] = h / stride;
            n.shape[3] = w / stride;
            if (n.op == Op::Dimshuffle) n.p[3] = n.shape[2] * n.shape[3];
        }
    }
    const int cols = w / kStride, rows = h / kStride;
    std::vector<Values> dense;
    if (!execute(graph, plan.data(), plan.size(), nullptr, &pixels, kDenseOutputs, 1, dense) ||
        dense.size() != 1 || dense[0].size() != size_t(rows * cols) * 5)
        return false;

    // Merge adjacent responses in scan order, then combine overlapping
    // runs in descending order of accumulated confidence.
    auto append = [&](const Proposal& p) {
        if (!boxes.empty() && boxes.back().overlaps(p))
            boxes.back().merge(p);
        else
            boxes.push_back(p);
    };
    for (int i = 0; i < rows * cols; ++i) {
        const auto* p = dense[0].data() + i * 5;
        if (p[0] <= .98f || *std::min_element(p + 1, p + 5) <= 0) continue;
        const float x = (i % cols * kStride - p[1]) * scale;
        const float y = (i / cols * kStride - p[2]) * scale;
        const float width = (p[1] + p[3]) * scale, height = (p[2] + p[4]) * scale;
        if (width <= 2 * kMaxSide * scale && height <= 2 * kMaxSide * scale)
            append({x, y, width, height, p[0]});
    }
    std::sort(boxes.begin(), boxes.end(), [](auto a, auto b) { return a.score > b.score; });
    std::vector<Proposal> runs;
    runs.swap(boxes);
    for (const auto& p : runs) append(p);
    return true;
}

// Model output order is contour, left eye/brow, mouth, nose, right eye/brow.
constexpr int kTags[] = {112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 145, 146, 147, 148,
                         149, 150, 151, 152, 153, 35,  32,  40,  41,  37,  33,  34,  38,  39,
                         0,   5,   6,   7,   1,   2,   3,   4,   80,  85,  92,  93,  94,  95,
                         96,  97,  84,  81,  83,  86,  87,  88,  89,  90,  91,  82,  68,  69,
                         70,  67,  71,  72,  73,  64,  65,  66,  51,  48,  56,  57,  53,  49,
                         50,  54,  55,  16,  21,  22,  23,  17,  18,  19,  20};
static_assert(std::size(kTags) == 81);

// Centered coordinates of the refinement model's input landmarks, in kTags order.
constexpr Point kRefinementShape[] = {
        {0.00333551504f, 0.454665512f},   {-0.385372579f, -0.165852413f},
        {-0.384687543f, -0.0769577250f},  {-0.377359867f, 0.0102730989f},
        {-0.361849099f, 0.0976065472f},   {-0.335633099f, 0.182367697f},
        {-0.294329703f, 0.260286689f},    {-0.238563299f, 0.328517377f},
        {-0.171775967f, 0.387380660f},    {-0.0938109234f, 0.435372323f},
        {0.382808119f, -0.170674160f},    {0.383858174f, -0.0825727284f},
        {0.378317446f, 0.00448649982f},   {0.364716500f, 0.0915865377f},
        {0.340726286f, 0.176544160f},     {0.301219016f, 0.254664809f},
        {0.246659607f, 0.323668689f},     {0.180415615f, 0.384054959f},
        {0.102740042f, 0.433443099f},     {-0.179699734f, -0.144008726f},
        {-0.252605468f, -0.165694475f},   {-0.219940871f, -0.151015982f},
        {-0.138707042f, -0.147536665f},   {-0.176073834f, -0.172845408f},
        {-0.101950221f, -0.154206097f},   {-0.177167267f, -0.194708437f},
        {-0.218656495f, -0.187624246f},   {-0.134797409f, -0.183255985f},
        {-0.310405493f, -0.247669995f},   {-0.258009940f, -0.254528612f},
        {-0.201028988f, -0.256874770f},   {-0.142424956f, -0.251773894f},
        {-0.0830026418f, -0.251807183f},  {-0.264032811f, -0.290770561f},
        {-0.202050731f, -0.299926698f},   {-0.137596011f, -0.289381653f},
        {-0.146175265f, 0.201840624f},    {-0.000791096070f, 0.283256680f},
        {-0.0750622377f, 0.225329757f},   {-0.109249108f, 0.241930827f},
        {-0.0644259602f, 0.271653920f},   {0.0745023340f, 0.223678842f},
        {0.109071091f, 0.240855843f},     {0.0618265234f, 0.271299183f},
        {-0.000687034393f, 0.235794231f}, {0.144962311f, 0.199430823f},
        {-0.000766128825f, 0.206467628f}, {-0.0362251103f, 0.170305654f},
        {-0.0947600156f, 0.182374611f},   {-0.0731430054f, 0.201458395f},
        {0.0342454650f, 0.169624850f},    {0.0923287049f, 0.181250960f},
        {0.0722753629f, 0.200625673f},    {-0.000886080845f, 0.177260369f},
        {-0.0564441048f, -0.152499899f},  {-0.0869263858f, -0.00817672070f},
        {-0.0606784932f, 0.0843691677f},  {-0.000872463628f, 0.102070637f},
        {0.0549874678f, -0.152245909f},   {0.0827486143f, -0.00899693184f},
        {0.0586525872f, 0.0838511959f},   {-0.113195099f, 0.0548729040f},
        {0.108700804f, 0.0555735044f},    {-0.00182453624f, 0.0357164443f},
        {0.181058437f, -0.144406334f},    {0.0989854112f, -0.154270843f},
        {0.137898713f, -0.147511035f},    {0.218850687f, -0.152401492f},
        {0.173600718f, -0.173561364f},    {0.249120951f, -0.166673899f},
        {0.176304087f, -0.195097134f},    {0.133399531f, -0.184274599f},
        {0.216882557f, -0.187623665f},    {0.0813819915f, -0.254356682f},
        {0.143778279f, -0.253243566f},    {0.203952044f, -0.258181095f},
        {0.257897407f, -0.256117553f},    {0.307060689f, -0.249710098f},
        {0.138511494f, -0.292494237f},    {0.202806056f, -0.302294582f},
        {0.263057470f, -0.291987270f},
};
static_assert(std::size(kRefinementShape) == std::size(kTags));

struct FaceTransform {
    Point center;
    double a, b;

    Point project(double u, double v) const {
        return {center.x + a * u - b * v, center.y + b * u + a * v};
    }

    double side() const { return std::hypot(a, b); }
};

// Fit all coarse landmarks to the normalized face, then invert the fit so
// sampling and projection use the same scale and in-plane rotation.
std::optional<FaceTransform> fitFace(Point center, int width, int height, const Values& points) {
    // Fit in image coordinates using the same precision as the landmark model.
    const float sx = width / 112.f, sy = height / 112.f;
    const float left = center.x - width * .5, top = center.y - height * .5;
    std::array<float, std::size(kTags)> x, y;
    float meanX = 0, meanY = 0;
    for (size_t i = 0; i < x.size(); ++i) {
        x[i] = points[2 * i] * sx + left;
        y[i] = points[2 * i + 1] * sy + top;
        meanX += x[i];
        meanY += y[i];
    }
    meanX /= x.size();
    meanY /= y.size();
    float dot = 0, cross = 0, energy = 0;
    for (size_t i = 0; i < x.size(); ++i) {
        const float u = kRefinementShape[i].x, v = kRefinementShape[i].y;
        const float dx = x[i] - meanX, dy = y[i] - meanY;
        dot += dx * u + dy * v;
        cross += dy * u - dx * v;
        energy += dx * dx + dy * dy;
    }
    const float norm = dot * dot + cross * cross;
    if (!(dot > 0 && norm > 0)) return std::nullopt;
    const float factor = energy / norm;
    FaceTransform face{{meanX, meanY}, dot * factor, cross * factor};
    const double side = face.side();
    const int span = std::max(width, height);
    if (!(side >= span * .5 && side <= span * 1.5)) return std::nullopt;
    return face;
}

constexpr int kFitTags[] = {36, 52, 66, 80, 81};
constexpr int kCropTags[] = {0, 33, 80, 17, 48, 81};
constexpr Point kCanonical[] = {{-.17607, -.172844},
                                {.17360, -.17356},
                                {-.00182, .0357164},
                                {-.14617, .20185},
                                {.14496, .19943}};

struct Lighting {
    float balance, center, cheeks;

    AcquiredInfo status() const {
        if (balance < .5f) return AcquiredInfo::INSUFFICIENT;
        if (cheeks < 100 || cheeks > 220) {
            if (center < 58) return AcquiredInfo::TOO_DARK;
            if (center > 220) return AcquiredInfo::TOO_BRIGHT;
        }
        return AcquiredInfo::GOOD;
    }
};

// The light meter samples axis-aligned rectangles in the original Y plane.
Lighting measureLight(const Nv21Image& image, const Landmarks& points) {
    const auto sensor = image.sensorImage();
    const auto* data = sensor.data;
    const int width = sensor.width, height = sensor.height;
    auto point = [&](int tag) { return image.sensorPoint(*points[tag]); };
    auto distance = [](Point a, Point b) { return std::hypot(a.x - b.x, a.y - b.y); };
    using Histogram = std::array<int, 32>;
    auto mean = [&](Point p, double spanX, double spanY, Histogram* bins = nullptr) {
        const int x0 = std::clamp(int(p.x - spanX * .5), 0, width);
        const int y0 = std::clamp(int(p.y - spanY * .5), 0, height);
        const int x1 = std::clamp(int(p.x + spanX * .5), 0, width);
        const int y1 = std::clamp(int(p.y + spanY * .5), 0, height);
        if (x0 >= x1 || y0 >= y1) return 128.f;
        uint32_t sum = 0;
        for (int y = y0; y < y1; ++y) {
            for (int x = x0; x < x1; ++x) {
                const uint8_t value = data[y * width + x];
                sum += value;
                if (bins) ++(*bins)[value >> 3];
            }
        }
        return float(sum) / ((x1 - x0) * (y1 - y0));
    };

    // Compare the histogram overlap and mean brightness of three symmetric regions.
    const Point eye = point(32), corner = point(33);
    const double eyeWidth = distance(eye, corner);
    const double side = eyeWidth + 20;
    float balance = 0;
    constexpr std::pair<int, int> pairs[] = {{37, 53}, {64, 65}, {80, 81}};
    for (const auto& [first, second] : pairs) {
        Histogram left{}, right{};
        const float a = mean(point(first), side, side, &left);
        const float b = mean(point(second), side, side, &right);
        int common = 0, total = 0;
        for (size_t i = 0; i < left.size(); ++i) {
            common += std::min(left[i], right[i]);
            total += std::max(left[i], right[i]);
        }
        const float overlap = total ? float(common) / total : 0.f;
        balance += std::min(1.f, 2 * overlap + .45f * (1 - std::abs(a - b) / 256));
    }

    const Point left = point(0), right = point(17), nose = point(67);
    const Point center{(left.x + right.x + 2 * nose.x) / 4, (left.y + right.y + 2 * nose.y) / 4};
    const double depth = distance(center, nose);
    if (!(depth > 0 && eyeWidth > 0)) return {};
    const float level = mean(center, std::abs(right.x - left.x), depth);
    const double span = distance(point(118), point(113));
    auto cheek = [&](int tag, double sign) {
        auto p = point(tag);
        p.x += sign * (corner.x - eye.x) + .5 * span * (nose.x - center.x) / depth;
        p.y += sign * (corner.y - eye.y) + .5 * span * (nose.y - center.y) / depth;
        return mean(p, eyeWidth, span);
    };
    return {balance / 3, level, (cheek(113, -1) + cheek(145, 1)) * .5f};
}

// A reversed axis maps an image edge to size - x and a pixel to size - 1 - x.
std::pair<int, int> reversedAxes(int rotation) {
    return {rotation == 1 || rotation == 2, rotation == 2 || rotation == 3};
}

// The attribute models use the same affine grid and five-bit interpolation weights.
template <typename SamplePixel>
void sampleAttribute(int w, int h, Point anchor, int side, double a, double b, double spanX,
                     double spanY, SamplePixel sample, int rotation = 0) {
    const auto [rx, ry] = reversedAxes(rotation);
    const double dx = a * spanX / side, dy = b * spanX / side;
    for (int y = 0; y < side; ++y) {
        const double v = (double(y) / side - .5) * spanY;
        const auto x0 = std::llrint((anchor.x - .5 * spanX * a - v * b) * 1024);
        const auto y0 = std::llrint((anchor.y - .5 * spanX * b + v * a) * 1024);
        for (int x = 0; x < side; ++x) {
            // Round ties in sensor order even when sampling the upright buffer.
            const auto sx = (x0 + std::llrint(x * dx * 1024) + 16 - rx) >> 5;
            const auto sy = (y0 + std::llrint(x * dy * 1024) + 16 - ry) >> 5;
            if (sx < 0 || sy < 0 || sx >= (w - 1) * 32 || sy >= (h - 1) * 32) continue;
            sample(y * side + x, sx / 32, sy / 32, sx % 32, sy % 32);
        }
    }
}

int interpolate(int a, int b, int c, int d, int fx, int fy) {
    const int top = a * (32 - fx) + b * fx;
    const int bottom = c * (32 - fx) + d * fx;
    return (top * (32 - fy) + bottom * fy + 512) / 1024;
}

Values attributeCrop(const uint8_t* gray, int w, int h, Point anchor, int side, double a, double b,
                     double spanX, double spanY, int rotation = 0) {
    Values pixels(side * side);
    auto store = [&](int i, int x, int y, int fx, int fy) {
        const auto* p = gray + y * w + x;
        pixels[i] = interpolate(p[0], p[1], p[w], p[w + 1], fx, fy);
    };
    sampleAttribute(w, h, anchor, side, a, b, spanX, spanY, store, rotation);
    return pixels;
}

// Fit the eye and mouth centers to the attribute model's normalized face.
bool predictVisibility(std::string_view eyeGraph, std::string_view mouthGraph, const uint8_t* gray,
                       int w, int h, const Landmarks& points, Visibility& result) {
    const Point left = *points[36], right = *points[52], mouth = *points[98];
    const Point mean{(left.x + right.x + mouth.x) / 3, (left.y + right.y + mouth.y) / 3};
    constexpr double dy = (.7925 - .28) / 3;
    constexpr double energy = 2 * .25 * .25 + 6 * dy * dy;
    const double a = (.25 * (right.x - left.x) + 3 * dy * (mouth.y - mean.y)) / energy;
    const double b = (.25 * (right.y - left.y) - 3 * dy * (mouth.x - mean.x)) / energy;
    if (!(a > 0) || !std::isfinite(b)) return false;
    const Point center{mean.x - b * (.5 - .28 - dy), mean.y + a * (.5 - .28 - dy)};

    auto crop = [&](Point anchor, int side, double spanX, double spanY) {
        return attributeCrop(gray, w, h, anchor, side, a, b, spanX, spanY);
    };

    auto classify = [](std::string_view graph, const auto& plan, const Values& image,
                       auto& status) {
        const int output = std::size(plan) - 1;
        std::vector<Values> scores;
        if (!execute(graph, plan, std::size(plan), nullptr, &image, &output, 1, scores) ||
            scores.front().size() != status.size())
            return false;
        std::copy_n(scores.front().begin(), status.size(), status.begin());
        return std::all_of(status.begin(), status.end(), [](float v) { return v >= 0 && v <= 1; });
    };

    // Both eyes use the same face mean and standard deviation.
    auto face = crop(center, 141, 1.1, 1.1);
    const float average = std::accumulate(face.begin(), face.end(), 0.f) / face.size();
    float variance = 0;
    for (float v : face) variance += (v - average) * (v - average);
    const float deviation = std::sqrt(variance / face.size());
    if (!(deviation > 1e-7f)) return false;
    auto classifyEye = [&](Point eye, double span, Visibility::Eye& status) {
        auto image = crop(eye, 80, span, .625);
        for (float& v : image) v = (v - average) / deviation;
        return classify(eyeGraph, kEyeStatus, image, status);
    };
    if (!classifyEye(left, .625, result.left) || !classifyEye(right, -.625, result.right))
        return false;

    // Bound the nose, chin and mouth corners in the aligned coordinate system.
    const double norm = a * a + b * b;
    if (!(norm > 0)) return false;
    Point low{}, high{};
    for (int tag : {66, 112, 80, 81}) {
        const double x = points[tag]->x - mouth.x, y = points[tag]->y - mouth.y;
        const double u = (a * x + b * y) / norm, v = (a * y - b * x) / norm;
        low = {std::min(low.x, u), std::min(low.y, v)};
        high = {std::max(high.x, u), std::max(high.y, v)};
    }
    if (!(high.x > low.x && high.y > low.y)) return false;
    const double u = (high.x + low.x) / 2, v = (high.y + low.y) / 2;
    const Point anchor{mouth.x + a * u - b * v, mouth.y + b * u + a * v};
    return classify(mouthGraph, kMouthStatus, crop(anchor, 80, high.x - low.x, high.y - low.y),
                    result.mouth);
}

}  // namespace

bool Visibility::clear() const {
    const float closed = (left[1] + left[3]) * (right[1] + right[3]);
    const float visible = (1 - (left[4] + left[5])) * (1 - (right[4] + right[5]));
    const float occluded = .7f * (1 - visible);
    if (occluded > closed && occluded > 1 - occluded - closed) return false;
    // The first two classes correspond to a mask or another obstruction.
    return std::max(mouth[2], mouth[3]) > std::max(mouth[0], mouth[1]);
}

std::optional<std::string_view> featurePayload(std::string_view model) {
    if (model.size() < 16 || model.substr(0, 4) != "ulk0") return std::nullopt;
    const size_t count = readLe32(model, 12);
    if (count > (model.size() - 16) / 8) return std::nullopt;
    size_t cursor = 16 + 8 * count;
    size_t featureStart = 0, featureSize = 0;
    for (size_t i = 0; i < count; ++i) {
        const auto record = model.substr(cursor);
        if (record.size() < 16 || record.substr(4, 8) != "mgf00001") return std::nullopt;
        const size_t length = readLe32(record, 0);
        if (length < 13 || length > record.size() - 4) return std::nullopt;
        const auto header = record.substr(0, 4 + length);
        const size_t sections = readLe32(header, 12);
        if (!sections || sections > (header.size() - 17) / 16) return std::nullopt;
        const size_t label = 16 + 16 * sections;
        const size_t labelSize = static_cast<uint8_t>(header[label]);
        if (labelSize > header.size() - label - 1) return std::nullopt;
        if (header.substr(label + 1, labelSize) == "ctx/feature") {
            if (featureSize || sections != 1) return std::nullopt;
            const size_t offset = readLe32(header, 16);
            featureSize = readLe32(header, 20);
            if (offset > record.size() || !featureSize || featureSize > record.size() - offset) {
                return std::nullopt;
            }
            featureStart = cursor + offset;
        }
        cursor += header.size();
    }
    if (!featureSize || featureStart < cursor) return std::nullopt;
    return model.substr(featureStart, featureSize);
}

// Only the OpenCL 1.2 entry points used by this model are required.
class PanoramaGpu {
    using Object = void*;
    using Uint = uint32_t;
    using Flags = uint64_t;
    using EventList = const Object*;
    using Notify = void (*)(const char*, const void*, size_t, void*);
    using BuildNotify = void (*)(Object, void*);
    static constexpr Flags kGpu = 4;
    static constexpr Flags kReadWrite = 1;
    static constexpr Flags kCopyReadOnly = (1 << 5) | (1 << 2);
    static constexpr Uint kBlocking = 1;
    static constexpr size_t kCount = std::size(kPanorama);
    static constexpr size_t kInput = 3 * 320 * 256;
    using Logits = std::array<float, 2>;
    struct Dispatch {
        Object kernel;
        size_t work[2];
    };
    struct Buffer {
        Object mem;
        size_t count;
        size_t last;
    };

#define CL_PROC(ret, name, ...) ret (*name)(__VA_ARGS__) = nullptr
    CL_PROC(int, clGetPlatformIDs, Uint, Object*, Uint*);
    CL_PROC(int, clGetDeviceIDs, Object, Flags, Uint, Object*, Uint*);
    CL_PROC(int, clGetDeviceInfo, Object, Uint, size_t, void*, size_t*);
    CL_PROC(Object, clCreateContext, const intptr_t*, Uint, const Object*, Notify, void*, int*);
    CL_PROC(Object, clCreateCommandQueue, Object, Object, Flags, int*);
    CL_PROC(Object, clCreateProgramWithSource, Object, Uint, const char**, const size_t*, int*);
    CL_PROC(int, clBuildProgram, Object, Uint, const Object*, const char*, BuildNotify, void*);
    CL_PROC(Object, clCreateBuffer, Object, Flags, size_t, void*, int*);
    CL_PROC(Object, clCreateKernel, Object, const char*, int*);
    CL_PROC(int, clSetKernelArg, Object, Uint, size_t, const void*);
    CL_PROC(int, clEnqueueWriteBuffer, Object, Object, Uint, size_t, size_t, const void*, Uint,
            EventList, Object*);
    CL_PROC(int, clEnqueueNDRangeKernel, Object, Object, Uint, const size_t*, const size_t*,
            const size_t*, Uint, EventList, Object*);
    CL_PROC(int, clEnqueueReadBuffer, Object, Object, Uint, size_t, size_t, void*, Uint, EventList,
            Object*);
    CL_PROC(int, clEnqueueFillBuffer, Object, Object, const void*, size_t, size_t, size_t, Uint,
            EventList, Object*);
    CL_PROC(int, clFlush, Object);
    CL_PROC(int, clFinish, Object);
    CL_PROC(int, clReleaseKernel, Object);
    CL_PROC(int, clReleaseMemObject, Object);
    CL_PROC(int, clReleaseProgram, Object);
    CL_PROC(int, clReleaseCommandQueue, Object);
    CL_PROC(int, clReleaseContext, Object);
#undef CL_PROC

    void* mLib = nullptr;
    Object mContext = nullptr;
    Object mQueue = nullptr;
    Object mProgram = nullptr;
    std::vector<Dispatch> mSteps;
    std::vector<Object> mConstants;
    std::vector<Buffer> mBuffers;
    Object mInput = nullptr;
    Object mOutput = nullptr;
    std::atomic<bool> mReady{false};
    std::mutex mMutex;

    bool open() {
        mLib = dlopen("/vendor/lib64/libOpenCL.so", RTLD_NOW | RTLD_LOCAL);
        if (!mLib) return false;
#define LOAD(name) \
    if (!(name = reinterpret_cast<decltype(name)>(dlsym(mLib, #name)))) return false
        LOAD(clGetPlatformIDs);
        LOAD(clGetDeviceIDs);
        LOAD(clGetDeviceInfo);
        LOAD(clCreateContext);
        LOAD(clCreateCommandQueue);
        LOAD(clCreateProgramWithSource);
        LOAD(clBuildProgram);
        LOAD(clCreateBuffer);
        LOAD(clCreateKernel);
        LOAD(clSetKernelArg);
        LOAD(clEnqueueWriteBuffer);
        LOAD(clEnqueueNDRangeKernel);
        LOAD(clEnqueueReadBuffer);
        LOAD(clEnqueueFillBuffer);
        LOAD(clFlush);
        LOAD(clFinish);
        LOAD(clReleaseKernel);
        LOAD(clReleaseMemObject);
        LOAD(clReleaseProgram);
        LOAD(clReleaseCommandQueue);
        LOAD(clReleaseContext);
#undef LOAD
        Object platform = nullptr, device = nullptr;
        if (clGetPlatformIDs(1, &platform, nullptr) || !platform ||
            clGetDeviceIDs(platform, kGpu, 1, &device, nullptr) || !device)
            return false;
        constexpr Uint kDeviceName = 0x102b;
        char name[256]{};
        if (clGetDeviceInfo(device, kDeviceName, sizeof(name), name, nullptr) ||
            !std::string_view(name, sizeof(name)).starts_with("QUALCOMM Adreno"))
            return false;
        mContext = clCreateContext(nullptr, 1, &device, nullptr, nullptr, nullptr);
        if (!mContext) return false;
        mQueue = clCreateCommandQueue(mContext, device, 0, nullptr);
        if (!mQueue) return false;
        const char* source = kSource;
        mProgram = clCreateProgramWithSource(mContext, 1, &source, nullptr, nullptr);
        return mProgram && clBuildProgram(mProgram, 1, &device, nullptr, nullptr, nullptr) == 0;
    }

    Object constant(const Node& n, std::string_view model) {
        const size_t count = product(n.shape);
        const size_t offset = n.p[0];
        if (offset > model.size() || count > (model.size() - offset) / sizeof(float))
            return nullptr;
        const auto [oc, ic, h, w] = n.shape;
        const char* data = model.data() + offset;
        Values packed;
        if (h > 1 || w > 1) {
            if (oc % 4) return nullptr;
            packed.resize(count);
            for (int o = 0; o < oc; ++o) {
                for (int i = 0; i < ic; ++i) {
                    for (int k = 0; k < h * w; ++k) {
                        const int dst = ((o / 4 * h * w + k) * ic + i) * 4 + o % 4;
                        const int src = (o * ic + i) * h * w + k;
                        std::memcpy(&packed[dst], data + src * sizeof(float), sizeof(float));
                    }
                }
            }
            data = reinterpret_cast<const char*>(packed.data());
        }
        auto mem = clCreateBuffer(mContext, kCopyReadOnly, count * sizeof(float),
                                  const_cast<char*>(data), nullptr);
        if (mem) mConstants.push_back(mem);
        return mem;
    }

    template <typename... Args>
    bool dispatch(const char* name, size_t x, size_t y, Args... args) {
        auto kernel = clCreateKernel(mProgram, name, nullptr);
        if (!kernel) return false;
        mSteps.push_back({kernel, {x, y}});
        Uint index = 0;
        return ((clSetKernelArg(kernel, index++, sizeof(args), &args) == 0) && ...);
    }

    // Each fused operation reads its inputs before the queue can reuse their storage.
    Object tensor(size_t start, size_t end, size_t count) {
        Buffer* best = nullptr;
        for (auto& b : mBuffers) {
            if (b.last < start && b.count >= count && (!best || b.count < best->count)) best = &b;
        }
        if (best) {
            best->last = end;
            return best->mem;
        }
        auto mem = clCreateBuffer(mContext, kReadWrite, count * sizeof(float), nullptr, nullptr);
        if (mem) mBuffers.push_back({mem, count, end});
        return mem;
    }

    // The authenticated panorama graph and the packed 1x1 weights share a fixed layout.
    bool build(std::string_view model) {
        std::array<Object, kCount> data{};
        std::array<size_t, kCount> last{};
        for (size_t i = 0; i < kCount; ++i) {
            const auto& n = kPanorama[i];
            for (int j = 0; j < n.arity; ++j) last[n.inputs[j]] = i;
            if (n.op == Op::Floats && !(data[i] = constant(n, model))) return false;
        }
        mInput = data[0] = tensor(0, last[0], kInput);
        if (!mInput) return false;
        for (size_t i = 1; i < kCount; ++i) {
            const auto& n = kPanorama[i];
            if (n.op == Op::Floats) continue;
            const auto [batch, oc, h, w] = n.shape;
            const size_t plane = h * w;
            Object x = data[n.inputs[0]];
            if (!x || batch != 1) return false;
            if (n.op == Op::Elemwise && n.p[0] == 11) {
                // Fuse negation, concatenation and max pooling.
                if (i + 2 >= kCount || kPanorama[i + 1].op != Op::Concat ||
                    kPanorama[i + 2].op != Op::Pooling)
                    return false;
                Object y = data[i + 2] = tensor(i, last[i + 2], product(kPanorama[i + 2].shape));
                if (!y || !dispatch("signedpool", plane / 4, oc / 4, x, y)) return false;
                i += 2;
                continue;
            }
            if (n.op == Op::Pooling) {
                Object y = data[i] = tensor(i, last[i], product(n.shape));
                if (!y) return false;
                if (plane == 1) {
                    if (!dispatch("reduce80", oc / 4, 1, x, y)) return false;
                } else if (!dispatch("average", plane, oc / 4, x, y, w))
                    return false;
                continue;
            }
            if (n.op != Op::Convolution || i + 2 >= kCount) return false;
            const int kernel = n.inputs[1];
            const auto [outputs, inputs, kh, kw] = kPanorama[kernel].shape;
            auto weights = data[kernel], bias = data[i + 1];
            if (!weights || !bias || outputs != oc || kh != kw) return false;

            // Each convolution is followed by a bias and optional residual and ReLU.
            size_t end = i + 2;
            auto follows = [&](size_t j, int op) {
                return j < kCount && kPanorama[j].op == Op::Elemwise && kPanorama[j].p[0] == op &&
                       kPanorama[j].shape == n.shape;
            };
            if (!follows(end, 16) || kPanorama[end].inputs[0] != int(i)) return false;
            const int residual = follows(end + 1, 16);
            Object skip = residual ? data[kPanorama[++end].inputs[1]] : x;
            const int relu = follows(end + 1, 0);
            end += relu;
            Object y = data[end] = tensor(i, last[end], product(n.shape));
            if (!y || !skip) return false;
            if (kh == 5) {
                if (!dispatch("rgb", plane, oc / 4, x, weights, bias, y)) return false;
            } else if (kh == 3) {
                if (!dispatch("spatial", plane, oc / 4, x, weights, bias, y, w, h, n.p[2]))
                    return false;
            } else if (end == kCount - 1) {
                mOutput = y;
                if (!dispatch("final2", 2, 1, x, weights, bias, y)) return false;
            } else if (kh != 1 || plane % 4 || oc % 8 || inputs % 4 ||
                       !dispatch("point", plane / 4, oc / 8, x, weights, bias, y, skip, inputs,
                                 residual, relu))
                return false;
            i = end;
        }
        return mOutput != nullptr;
    }

    // Use a blocking upload so an error cannot leave the driver reading a released image.
    bool submit(const Values& pixels) {
        if (pixels.size() != kInput ||
            clEnqueueWriteBuffer(mQueue, mInput, kBlocking, 0, kInput * sizeof(float),
                                 pixels.data(), 0, nullptr, nullptr))
            return false;
        for (const auto& step : mSteps) {
            if (clEnqueueNDRangeKernel(mQueue, step.kernel, 2, nullptr, step.work, nullptr, 0,
                                       nullptr, nullptr))
                return false;
        }
        return clFlush(mQueue) == 0;
    }

    bool clear() {
        const float zero = 0;
        bool ok = true;
        for (auto& b : mBuffers) {
            if (clEnqueueFillBuffer(mQueue, b.mem, &zero, sizeof(zero), 0, b.count * sizeof(float),
                                    0, nullptr, nullptr))
                ok = false;
        }
        return clFinish(mQueue) == 0 && ok;
    }

  public:
    explicit PanoramaGpu(std::string_view model) {
        if (!open() || !build(model)) return;
        mReady = true;

        // Check the compiled kernels against CPU logits for two synthetic inputs.
        // Both sides of the decision boundary must work before the first camera frame.
        auto check = [&](const Values& pixels, const Logits& expected) {
            auto raw = run(pixels, [] {});
            return raw && std::abs((*raw)[0] - expected[0]) < .001f &&
                   std::abs((*raw)[1] - expected[1]) < .001f;
        };
        Values pixels(kInput, 255.f);
        if (!check(pixels, {1.19335938f, -1.1015625f})) {
            mReady = false;
            return;
        }
        uint32_t seed = 9345;
        for (size_t i = 0; i < 2 * kInput; ++i) seed = seed * 1664525u + 1013904223u;
        for (auto& pixel : pixels) {
            seed = seed * 1664525u + 1013904223u;
            pixel = static_cast<float>(seed >> 24);
        }
        mReady = check(pixels, {.363525391f, -.344482422f});
    }

    bool ready() const { return mReady; }

    ~PanoramaGpu() {
        if (mQueue) clFinish(mQueue);
        for (const auto& step : mSteps) clReleaseKernel(step.kernel);
        for (const auto& b : mBuffers) clReleaseMemObject(b.mem);
        for (auto mem : mConstants) clReleaseMemObject(mem);
        if (mProgram) clReleaseProgram(mProgram);
        if (mQueue) clReleaseCommandQueue(mQueue);
        if (mContext) clReleaseContext(mContext);
        if (mLib) dlclose(mLib);
    }

    // Hold the queue until all reads and the wipe have completed, even on mismatches.
    template <typename Work>
    std::optional<Logits> run(const Values& pixels, Work work) {
        std::lock_guard guard(mMutex);
        const bool ok = mReady && submit(pixels);
        work();
        if (!mReady) return std::nullopt;
        Logits raw{};
        const bool read = ok && !clEnqueueReadBuffer(mQueue, mOutput, kBlocking, 0, sizeof(raw),
                                                     raw.data(), 0, nullptr, nullptr);
        mReady = clear() && read && std::isfinite(raw[0] - raw[1]);
        if (!mReady) return std::nullopt;
        return raw;
    }

  private:
    // Store four channels per pixel. The 1x1 kernel accumulates eight outputs for four pixels.
    static constexpr const char* kSource = R"CLC(
#pragma OPENCL FP_CONTRACT OFF

float4 store4(float4 v) {
    return as_float4(as_uint4(v) & 0xffffe000u);
}

kernel void rgb(global const float* x, global const float4* w, global const float4* bias,
                global float4* y) {
    int p = get_global_id(0), o = get_global_id(1);
    int xx = p % 128, yy = p / 128;
    float4 s = 0;
    for (int c = 0; c < 3; c++)
        for (int ky = 0; ky < 5; ky++)
            for (int kx = 0; kx < 5; kx++) {
                int a = 2 * xx + kx - 2, b = 2 * yy + ky - 2;
                if ((uint)a < 256 && (uint)b < 320)
                    s = mad((float4)(x[(c * 320 + b) * 256 + a]),
                            w[((o * 5 + ky) * 5 + kx) * 3 + c], s);
            }
    y[o * 20480 + p] = store4(fmax(s + bias[o], 0.0f));
}

kernel void signedpool(global const float4* x, global float4* y) {
    int p = get_global_id(0), o = get_global_id(1);
    int xx = (p % 64) * 2, yy = (p / 64) * 2;
    float4 hi = (float4)0, lo = (float4)INFINITY;
    for (int b = yy - 1; b <= yy + 1; b++)
        for (int a = xx - 1; a <= xx + 1; a++) {
            if (a >= 0 && b >= 0) {
                float4 v = x[o * 20480 + b * 128 + a];
                hi = fmax(hi, v);
                lo = fmin(lo, v);
            }
        }
    y[o * 5120 + p] = hi;
    y[(o + 4) * 5120 + p] = -lo;
}

kernel void average(global const float4* x, global float4* y, int width) {
    int p = get_global_id(0), o = get_global_id(1), plane = get_global_size(0);
    int ix = o * plane * 4 + (p / width) * width * 4 + (p % width) * 2;
    y[o * plane + p] = store4((x[ix] + x[ix + 1] + x[ix + 2 * width] +
                               x[ix + 2 * width + 1]) * 0.25f);
}

kernel void spatial(global const float4* x, global const float4* w, global const float4* bias,
                    global float4* y, int width, int height, int stride) {
    int p = get_global_id(0), o = get_global_id(1);
    int xx = p % width, yy = p / width;
    float4 r = 0;
    x += o * width * height * stride * stride;
    w += o * 36;
    for (int i = 0; i < 4; i++)
        for (int ky = 0; ky < 3; ky++)
            for (int kx = 0; kx < 3; kx++) {
                int a = stride * xx + kx - 1, b = stride * yy + ky - 1;
                if ((uint)a < (uint)(width * stride) && (uint)b < (uint)(height * stride)) {
                    float v = ((global const float*)x)[(b * width * stride + a) * 4 + i];
                    r = mad((float4)(v), w[(ky * 3 + kx) * 4 + i], r);
                }
            }
    y[o * width * height + p] = store4(fmax(r + bias[o], 0.0f));
}

#define TILE 4

kernel void point(global const float4* x, global const float8* w, global const float4* bias,
                  global float4* y, global const float4* skip, int ic, int residual, int relu) {
    int p = get_global_id(0) * TILE, o = get_global_id(1);
    int plane = get_global_size(0) * TILE;
    float8 r[TILE];
    for (int i = 0; i < TILE; i++) r[i] = 0;
    w += o * ic;
    for (int j = 0; j < ic / 4; j++) {
        float8 a = w[j * 4], b = w[j * 4 + 1], c = w[j * 4 + 2], d = w[j * 4 + 3];
        for (int i = 0; i < TILE; i++) {
            float4 v = x[j * plane + p + i];
            float8 s = mad((float8)(v.x), a, r[i]);
            s = mad((float8)(v.y), b, s);
            s = mad((float8)(v.z), c, s);
            r[i] = mad((float8)(v.w), d, s);
        }
    }
    int dst = o * 2 * plane + p;
    float8 off = (float8)(bias[o * 2], bias[o * 2 + 1]);
    for (int i = 0; i < TILE; i++) {
        float8 v = r[i] + off;
        if (residual) {
            v = (float8)(store4(v.lo) + skip[dst + i],
                         store4(v.hi) + skip[dst + i + plane]);
        }
        if (relu) v = fmax(v, 0.0f);
        y[dst + i] = store4(v.lo);
        y[dst + i + plane] = store4(v.hi);
    }
}

kernel void reduce80(global const float4* x, global float4* y) {
    int i = get_global_id(0);
    float4 s = 0;
    for (int k = 0; k < 80; k++) s += x[i * 80 + k];
    y[i] = store4(s / 80.0f);
}

kernel void final2(global const float* x, global const float* w, global const float* b,
                   global float* y) {
    int i = get_global_id(0);
    float s = 0;
    for (int k = 0; k < 896; k++) s = mad(x[k], w[i * 896 + k], s);
    y[i] = as_float(as_uint(s + b[i]) & 0xffffe000u);
}
)CLC";
};

Recognizer::~Recognizer() = default;

Recognizer::Recognizer() : mConstants(std::size(kPlan)) {}

std::optional<std::string> decodePanorama(std::string_view resource) {
    constexpr Digest expected = {0xc4, 0xf4, 0xa2, 0xa3, 0x7c, 0x86, 0x5a, 0x93, 0x9b, 0x3d, 0xcc,
                                 0x1d, 0x66, 0x8b, 0xfe, 0xa5, 0x31, 0x49, 0x1f, 0xe6, 0x1a, 0xa7,
                                 0xb0, 0x10, 0xd2, 0x38, 0x94, 0x31, 0xc3, 0xde, 0xc2, 0xe1};
    constexpr Digest modelDigest = {0xb6, 0x3f, 0x8b, 0x85, 0x53, 0x86, 0x1d, 0x7e,
                                    0x59, 0x55, 0xad, 0x24, 0xc5, 0x1c, 0x92, 0xe7,
                                    0x10, 0x93, 0xaf, 0x8f, 0xeb, 0x7c, 0x6c, 0x05,
                                    0xf9, 0xe5, 0x9b, 0x45, 0x27, 0x56, 0xae, 0xb6};
    if (resource.size() != 8963965 || !matchesDigest(resource, expected)) return std::nullopt;
    // The panorama graph embeds an uncompressed DLC model.
    constexpr size_t header = 45, offset = 71 + 542, size = 8962771;
    FeatureStream stream(0x5d563a91d8e7e519ULL);
    for (size_t i = 0; i < offset; ++i) stream.next();
    std::string model(resource.substr(header + offset, size));
    for (char& byte : model) byte ^= stream.next();
    if (!matchesDigest(model, modelDigest)) return std::nullopt;

    // Convert the verified DLC weights to the layout used by each kernel once at load time.
    Values kernel;
    for (const auto& node : kPanorama) {
        if (node.op != Op::Floats) continue;
        const size_t kernelOffset = node.p[0];
        kernel.resize(product(node.shape));
        if (kernelOffset > model.size() ||
            kernel.size() > (model.size() - kernelOffset) / sizeof(float))
            return std::nullopt;
        char* data = model.data() + kernelOffset;
        // Constants in the embedded graph need not be aligned.
        for (size_t i = 0; i < kernel.size(); ++i) {
            float value;
            std::memcpy(&value, data + i * sizeof(float), sizeof(value));
            value = panoramaValue(value);
            std::memcpy(data + i * sizeof(float), &value, sizeof(value));
        }
        if (!node.p[1]) continue;
        const auto [oc, ic, h, w] = node.shape;
#if defined(__aarch64__)
        if (usePackedPointwise(node.shape)) {
            for (int o = 0; o < oc; o += kPointwiseBlock) {
                for (int i = 0; i < ic; ++i) {
                    std::memcpy(&kernel[o * ic + i * kPointwiseBlock],
                                data + (i * oc + o) * sizeof(float),
                                kPointwiseBlock * sizeof(float));
                }
            }
            std::memcpy(data, kernel.data(), kernel.size() * sizeof(float));
            continue;
        }
#endif
        for (int o = 0; o < oc; ++o)
            for (int i = 0; i < ic; ++i)
                for (int k = 0; k < h * w; ++k) {
                    const int src = (k * ic + i) * oc + o;
                    std::memcpy(&kernel[(o * ic + i) * h * w + k], data + src * sizeof(float),
                                sizeof(float));
                }
        std::memcpy(data, kernel.data(), kernel.size() * sizeof(float));
    }
    return model;
}

std::unique_ptr<Recognizer> Recognizer::load(std::string_view model) {
    constexpr Digest modelDigest = {0xda, 0x9a, 0x89, 0xfa, 0x88, 0x68, 0xf1, 0x29,
                                    0x91, 0x81, 0x00, 0x5b, 0x08, 0xae, 0xd9, 0xbf,
                                    0x5f, 0x88, 0xce, 0xf2, 0x0f, 0xd2, 0x5f, 0xab,
                                    0x58, 0xcf, 0x9c, 0x48, 0x1a, 0x41, 0xfd, 0x6a};
    constexpr std::array<uint8_t, SHA256_DIGEST_LENGTH> expected = {
            0x96, 0x22, 0x85, 0x21, 0x08, 0x5d, 0x4a, 0xe1, 0x1b, 0x45, 0x07,
            0x13, 0xb1, 0xa8, 0x51, 0x94, 0x54, 0xa1, 0xf8, 0xf6, 0xad, 0x78,
            0xc9, 0xdb, 0xc4, 0x72, 0xa8, 0x8a, 0x7e, 0x00, 0xf7, 0xf8};
    const auto payload = featurePayload(model);
    if (model.size() != 20876650 || !payload || payload->size() != 17010704 ||
        !matchesDigest(model, modelDigest)) {
        return nullptr;
    }
    constexpr size_t graphOffset = 297, graphSize = 17010392;
    FeatureStream stream;
    for (size_t n = 0; n < graphOffset; ++n) stream.next();
    std::string graph(payload->substr(graphOffset, graphSize));
    for (char& byte : graph) byte ^= stream.next();
    if (!matchesDigest(graph, expected)) return nullptr;
    // Decode the immutable tensors once. The two branches share these weights.
    auto recognizer = std::unique_ptr<Recognizer>(new Recognizer);
    for (size_t i = 0; i < std::size(kPlan); ++i) {
        const Node& n = kPlan[i];
        if (!isConstant(n)) continue;
        auto& values = recognizer->mConstants[i];
        values.resize(product(n.shape));
        if (!loadConstant(graph, n, values)) return nullptr;
    }
    std::string().swap(graph);
    // These offsets and lengths apply only to the ULK model verified above.
    auto loadAttribute = [&](std::string& dst, size_t offset, size_t header, size_t length) {
        FeatureStream decoder;
        for (size_t i = 0; i < header; ++i) decoder.next();
        dst.assign(model.substr(offset + header, length));
        for (char& byte : dst) byte ^= decoder.next();
        return dst.compare(0, 8, "mgb0000a") == 0;
    };
    if (!loadAttribute(recognizer->mBlur, 17011082, 39, 323159) ||
        !loadAttribute(recognizer->mPose, 17334290, 31, 145217) ||
        !loadAttribute(recognizer->mEyeStatus, 17594722, 43, 116364) ||
        !loadAttribute(recognizer->mMouthStatus, 17479538, 47, 115123))
        return nullptr;

    constexpr size_t offsets[] = {18660282, 17711138, 18813258};
    constexpr size_t headers[] = {50, 61, 83};
    constexpr size_t lengths[] = {152905, 949064, 2063300};
    for (size_t i = 0; i < recognizer->mDetector.size(); ++i) {
        FeatureStream decoder;
        for (size_t j = 0; j < headers[i]; ++j) decoder.next();
        auto& stage = recognizer->mDetector[i];
        stage.assign(model.substr(offsets[i] + headers[i], lengths[i]));
        for (char& byte : stage) byte ^= decoder.next();
        if (stage.compare(0, 7, "mgb0001") != 0) return nullptr;
    }
    return recognizer;
}

std::optional<Embedding> Recognizer::extract(const uint8_t* gray, size_t bytes, int width,
                                             int height, size_t stride,
                                             const Landmarks& points) const {
    Crops crops;
    if (!alignFace(gray, bytes, width, height, stride, points, crops)) return std::nullopt;
    ScopedInferenceCpus cpus;
    return inferVerifiedGraph(mConstants.data(), crops, cpus.count() >= 2);
}

std::optional<Observation> Recognizer::detect(const uint8_t* gray, size_t bytes, int w, int h,
                                              DetectionIssue* issue, int rotation) const {
    if (issue) *issue = DetectionIssue::Invalid;
    if (!gray || w < 64 || h < 64 || w > 4096 || h > 4096 || bytes < size_t(w) * h ||
        rotation < 0 || rotation > 3)
        return std::nullopt;
    ScopedInferenceCpus cpus;
    std::vector<Proposal> boxes;
    if (!denseProposals(mDetector[0], gray, w, h, boxes)) return std::nullopt;

    const auto [rx, ry] = reversedAxes(rotation);
    std::optional<FaceTransform> selected;
    float confidence = 0;
    std::vector<Proposal> tried;
    for (const auto& box : boxes) {
        if (std::any_of(tried.begin(), tried.end(), [&](const auto& b) { return box.overlaps(b); }))
            continue;
        if (tried.size() == 10) {
            if (issue) *issue = DetectionIssue::Ambiguous;
            return std::nullopt;
        }
        tried.push_back(box);
        // DenseBox v2 extends the top edge by one tenth of the predicted height.
        const int left = int(box.x), right = int(box.x + box.width);
        const int bottom = int(box.y + box.height);
        const int top = int(box.y) - (bottom - int(box.y)) / 10;
        const int width = right - left, height = bottom - top;
        if (width < 24 || height < 24) continue;
        const Point center{(left + right) * .5 - rx, (top + bottom) * .5 - ry};
        auto crop = attributeCrop(gray, w, h, center, 112, 1, 0, width, height, rotation);
        auto rect = runDetectorStage(1, mDetector[1], crop);
        if (rect.size() != 2 || rect[0].size() != 2 || rect[1].size() != 162) return std::nullopt;
        auto candidate = fitFace(center, width, height, rect[1]);
        if (!candidate) continue;
        if (confidence > .4f && rect[0][1] > .4f) {
            if (issue) *issue = DetectionIssue::Ambiguous;
            return std::nullopt;
        }
        if (rect[0][1] > confidence) {
            selected = candidate;
            confidence = rect[0][1];
        }
    }
    if (!selected) {
        if (issue) *issue = DetectionIssue::NotFound;
        return std::nullopt;
    }
    const auto& face = *selected;
    auto aligned = attributeCrop(gray, w, h, face.center, 112, face.a, face.b, 1, 1, rotation);
    auto ext = runDetectorStage(2, mDetector[2], aligned);
    if (ext.size() != 5 || ext[0].size() != 162 || ext[1].size() != 1 || ext[2].size() != 4 ||
        ext[3].size() != 8 || ext[4].size() != 2 || !(ext[1][0] > 0))
        return std::nullopt;
    Observation obs{};
    const double side = face.side();
    obs.region = {float(face.center.x), float(face.center.y), float(side)};
    obs.confidence = confidence;
    auto& pts = obs.points;
    for (size_t i = 0; i < std::size(kTags); ++i) {
        Point p = face.project(ext[0][2 * i] - .5, ext[0][2 * i + 1] - .5);
        // The jaw contour is not a crop anchor. The chin can fall just below a portrait.
        const double margin = kTags[i] >= 112 ? side * .08 : 0;
        if (!(p.x >= -margin && p.x < w + margin && p.y >= -margin && p.y < h + margin)) {
            if (issue) *issue = DetectionIssue::Outside;
            return std::nullopt;
        }
        pts[kTags[i]] = p;
    }
    // Eye centers use both corners and the upper and lower lid landmarks.
    auto eyeCenter = [&](int start) {
        Point sum{};
        for (int i = start; i < start + 4; ++i) {
            sum.x += pts[i]->x;
            sum.y += pts[i]->y;
        }
        return Point{sum.x / 4, sum.y / 4};
    };
    pts[36] = eyeCenter(32);
    pts[52] = eyeCenter(48);
    pts[98] = Point{(pts[80]->x + pts[81]->x) / 2, (pts[80]->y + pts[81]->y) / 2};
    obs.leftClosed = ext[4][0];
    obs.rightClosed = ext[4][1];
    if (!predictVisibility(mEyeStatus, mMouthStatus, gray, w, h, pts, obs.visibility))
        return std::nullopt;
    return obs;
}

std::optional<Pose> Recognizer::pose(const uint8_t* gray, int w, int h,
                                     const Landmarks& points) const {
    if (!gray || w < 2 || h < 2 || w > 4096 || h > 4096 || !points[37] || !points[53])
        return std::nullopt;
    const auto left = *points[37], right = *points[53];
    const double angle = std::atan2(right.y - left.y, right.x - left.x);
    const double c = std::cos(angle), s = std::sin(angle);
    // Bound the face after leveling the eyes. Pose uses a ten percent border.
    Point low{double(w + h), double(w + h)}, high{-low.x, -low.y};
    for (int tag : kTags) {
        if (!points[tag]) return std::nullopt;
        const auto [x, y] = *points[tag];
        if (!std::isfinite(x) || !std::isfinite(y)) return std::nullopt;
        const double u = c * x + s * y, v = c * y - s * x;
        low = {std::min(low.x, u), std::min(low.y, v)};
        high = {std::max(high.x, u), std::max(high.y, v)};
    }
    const double side = std::max(high.x - low.x, high.y - low.y) * 1.1;
    if (!(side > 0 && side <= 2 * (w + h))) return std::nullopt;
    const double u = (low.x + high.x) * .5, v = (low.y + high.y) * .5;
    const Point center{c * u - s * v, c * v + s * u};
    auto input = attributeCrop(gray, w, h, center, 65, c, s, side, side);
    const float mean = std::accumulate(input.begin(), input.end(), 0.f) / input.size();
    float variance = 0;
    for (auto& value : input) {
        value -= mean;
        variance += value * value;
    }
    const float deviation = std::sqrt(variance / input.size()) + 1e-7f;
    for (auto& value : input) value /= deviation;
    constexpr int output = std::size(kPose) - 1;
    std::vector<Values> result;
    if (!execute(mPose, kPose, std::size(kPose), nullptr, &input, &output, 1, result) ||
        result.size() != 1 || result[0].size() != 3 || !std::isfinite(result[0][0]) ||
        !std::isfinite(result[0][1])) {
        return std::nullopt;
    }
    constexpr float degrees = 57.29747f;
    return Pose{-result[0][0] * degrees, result[0][1] * degrees};
}

std::optional<float> Recognizer::blurriness(const Nv21Image& image, const Landmarks& points) const {
    // Use the square enclosing the 81 detected landmarks, without rotating the face.
    Point low{double(image.width), double(image.height)}, high{};
    for (int tag : kTags) {
        if (!points[tag]) return std::nullopt;
        auto p = *points[tag];
        if (!std::isfinite(p.x) || !std::isfinite(p.y)) return std::nullopt;
        low = {std::min(low.x, p.x), std::min(low.y, p.y)};
        high = {std::max(high.x, p.x), std::max(high.y, p.y)};
    }
    const Point center{(low.x + high.x) / 2, (low.y + high.y) / 2};
    const double side = std::max(high.x - low.x, high.y - low.y);
    if (!(side > 0)) return std::nullopt;
    // The blur model expects planar BGR. Convert only the pixels needed by the crop.
    constexpr int size = 56;
    constexpr int plane = size * size;
    Values input(3 * plane);
    sampleAttribute(image.width, image.height, center, size, side, 0, 1, 1,
                    [&](int i, int x, int y, int fx, int fy) {
                        const auto a = image.pixel(x, y), b = image.pixel(x + 1, y);
                        const auto c = image.pixel(x, y + 1), d = image.pixel(x + 1, y + 1);
                        for (int ch = 0; ch < 3; ++ch) {
                            input[ch * plane + i] = interpolate(a[ch], b[ch], c[ch], d[ch], fx, fy);
                        }
                    });
    constexpr int output = std::size(kBlur) - 1;
    std::vector<Values> scores;
    if (!execute(mBlur, kBlur, std::size(kBlur), nullptr, &input, &output, 1, scores) ||
        scores.front().size() != 2) {
        return std::nullopt;
    }
    return scores[0][0];
}

constexpr int kPlane = 256 * 320;

using Color = std::array<float, 3>;

// Monochrome regions have nearly rank-one color covariance. Color frames
// still need to pass the panorama classifier.
std::optional<float> monochrome(const uint8_t* nv21, int rotation, int w, int h,
                                const Landmarks& points) {
    if (!points[36] || !points[52] || !points[98]) return std::nullopt;
    const double ex = (points[36]->x + points[52]->x) / 2;
    const double ey = (points[36]->y + points[52]->y) / 2;
    const double dx = points[98]->x - ex, dy = points[98]->y - ey;
    if (!(std::hypot(dx, dy) >= 1)) return std::nullopt;
    std::array<Color, 64 * 64> patch;
    Color mean{};
    for (int y = 0; y < 64; ++y) {
        for (int x = 0; x < 64; ++x) {
            double a = (x - 31.5) / 64, b = (y + .5) / 64;
            double sx = ex + a * dy + b * dx, sy = ey - a * dx + b * dy;
            if (!(sx >= 0 && sx < w && sy >= 0 && sy < h)) return std::nullopt;
            auto pixel = Nv21Image{nv21, w, h, rotation}.pixel(int(sx), int(sy));
            patch[y * 64 + x] = pixel;
            for (int i = 0; i < 3; ++i) mean[i] += pixel[i] / patch.size();
        }
    }
    Color cov[3]{};
    for (auto p : patch) {
        for (int i = 0; i < 3; ++i) p[i] -= mean[i];
        for (int i = 0; i < 3; ++i)
            for (int j = 0; j < 3; ++j) cov[i][j] += p[i] * p[j];
    }
    auto multiply = [&](Color v) {
        Color result{};
        for (int i = 0; i < 3; ++i)
            for (int j = 0; j < 3; ++j) result[i] += cov[i][j] * v[j];
        return result;
    };
    Color axis{1, 1, 1};
    for (int i = 0; i < 100; ++i) {
        auto v = multiply(axis);
        float length = std::hypot(v[0], v[1], v[2]);
        if (!(length > 0)) return std::nullopt;
        for (int j = 0; j < 3; ++j) axis[j] = v[j] / length;
    }
    Color projected = multiply(axis);
    float total = 0, residual = 0;
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j) {
            float diff = cov[i][j] - projected[i] * axis[j];
            total += cov[i][j] * cov[i][j];
            residual += diff * diff;
        }
    }
    if (!(total > 0)) return std::nullopt;
    return .5f * (1 - std::tanh(10 * (100 * std::sqrt(residual / total) - .2f)));
}

// Both crops use half-pixel coordinates and eleven fractional bits per axis.
template <typename Emit>
bool resizeBgr(const Nv21Image& image, int left, int top, int w, int h, int cols, int rows,
               Emit emit) {
    constexpr int unit = 1 << 11;
    constexpr int maxSide = 320;
    if (!image.data || left < 0 || top < 0 || w < 2 || h < 2 || w > image.width ||
        h > image.height || left > image.width - w || top > image.height - h || cols < 1 ||
        rows < 1 || cols > maxSide || rows > maxSide) {
        return false;
    }
    auto axis = [](int start, int length, int count) {
        std::array<std::pair<int, int>, maxSide> samples;
        const float step = 1.f / (float(count) / length);
        for (int i = 0; i < count; ++i) {
            const float pos = std::clamp(std::fma(i + .5f, step, -.5f), 0.f, length - 1.f);
            const int index = std::min(int(pos), length - 2);
            samples[i] = {start + index, int((pos - index) * unit)};
        }
        return samples;
    };
    const auto xs = axis(left, w, cols);
    const auto ys = axis(top, h, rows);
    for (int y = 0; y < rows; ++y) {
        const auto [iy, v] = ys[y];
        for (int x = 0; x < cols; ++x) {
            const auto [ix, u] = xs[x];
            const auto a = image.pixel(ix, iy), b = image.pixel(ix + 1, iy);
            const auto c = image.pixel(ix, iy + 1), d = image.pixel(ix + 1, iy + 1);
            std::array<int, 3> pixel;
            for (int ch = 0; ch < 3; ++ch) {
                const int first = int(a[ch]) * (unit - u) + int(b[ch]) * u;
                const int last = int(c[ch]) * (unit - u) + int(d[ch]) * u;
                pixel[ch] = (first * (unit - v) + last * v) >> 22;
            }
            emit(x, y, pixel);
        }
    }
    return true;
}

// Panorama mode 0 uses the bounding box of all landmarks.
std::vector<float> preparePanorama(const Nv21Image& image, const Landmarks& points) {
    float x0 = image.width, y0 = image.height, x1 = 0, y1 = 0;
    for (const auto& pt : points) {
        if (!pt) continue;
        if (!std::isfinite(pt->x) || !std::isfinite(pt->y)) return {};
        x0 = std::min(x0, float(pt->x));
        x1 = std::max(x1, float(pt->x));
        y0 = std::min(y0, float(pt->y));
        y1 = std::max(y1, float(pt->y));
    }
    if (!(x1 > x0 && y1 > y0)) return {};
    // Landmark inference runs on upright pixel indices. The panorama rotation
    // maps coordinates about the frame edges on each reversed sensor axis.
    const auto [dx, dy] = reversedAxes(image.rotation);
    const float span = ((x1 - x0) + (y1 - y0)) * .5f;
    auto bounds = [](float center, float size, int limit) {
        const float left = std::clamp(center - size * .5f, 0.f, std::max(0.f, limit - size));
        return std::pair{int(left), int(std::min(left + size, float(limit)))};
    };
    const auto [left, right] = bounds((x0 + x1) * .5f + dx, span * 3, image.width);
    const auto [top, bottom] = bounds((y0 + y1) * .5f + dy, span * 4, image.height);
    const int w = right - left, h = bottom - top;
    if (w < 2 || h < 2) return {};
    const bool wide = float(w) / h > 256.f / 320;
    const int cols = wide ? 256 : std::clamp(int(w * (320.f / h)), 1, 256);
    const int rows = wide ? std::clamp(int(h * (256.f / w)), 1, 320) : 320;

    std::vector<float> result(kPlane * 3);
    auto store = [&](int x, int y, const auto& pixel) {
        const int dst = (y + (320 - rows) / 2) * 256 + x + (256 - cols) / 2;
        for (int ch = 0; ch < 3; ++ch) result[ch * kPlane + dst] = pixel[ch];
    };
    if (!resizeBgr(image, left, top, w, h, cols, rows, store)) return {};
    return result;
}

// Compute the log odds directly from the logits to avoid log(0) during calibration.
float panoramaScore(const std::array<float, 2>& raw) {
    return 1.f / (1.f + std::exp(raw[0] - raw[1] - 1.673185f));
}

std::unique_ptr<Recognizer> Recognizer::loadForUnlock(std::string_view model,
                                                      std::string_view panorama) {
    std::unique_ptr<Recognizer> recognizer;
    std::optional<std::string> decoded;
    std::unique_ptr<PanoramaGpu> gpu;
    auto loadPanorama = [&] {
        {
            ScopedInferenceCpus cpus;
            decoded = decodePanorama(panorama);
        }
#if defined(__aarch64__)
        if (decoded) gpu = std::make_unique<PanoramaGpu>(*decoded);
#endif
    };
    runTogether(loadPanorama, [&] {
        ScopedInferenceCpus cpus;
        recognizer = load(model);
    });
    if (!recognizer || !decoded) return nullptr;
    recognizer->mPanorama = std::move(*decoded);
    if (gpu && gpu->ready()) {
        LOG(INFO) << "MG panorama using OpenCL";
        recognizer->mGpu = std::move(gpu);
    } else {
        LOG(INFO) << "MG panorama using CPU";
    }
    return recognizer;
}

// GPU multiply-add precision differs between drivers. Recheck near-threshold scores
// with the CPU classifier so rounding never resolves a close decision on the GPU.
std::optional<bool> gpuLiveness(const std::optional<std::array<float, 2>>& raw) {
    if (!raw || !std::isfinite((*raw)[0] - (*raw)[1])) return std::nullopt;
    const float score = panoramaScore(*raw);
    if (std::abs(score - .5f) <= .01f) return std::nullopt;
    return score <= .5f;
}

Sample Recognizer::analyze(const Nv21Image& image, const std::vector<uint8_t>& gray,
                           const Landmarks& points) const {
    ScopedInferenceCpus cpus;
    Sample sample;
    auto compute = [&] {
        sample.feature =
                extract(gray.data(), gray.size(), image.width, image.height, image.width, points);
    };
    if (mGpu && mGpu->ready()) {
        const auto mono = monochrome(image.data, image.rotation, image.width, image.height, points);
        if (mono && std::isfinite(*mono) && *mono >= 0 && *mono <= .5f) {
            if (cpus.count() >= 3) {
                // Overlap the upload and readback with both CPU feature branches.
                runTogether(compute, [&] {
                    const auto pixels = preparePanorama(image, points);
                    sample.live = gpuLiveness(mGpu->run(pixels, [] {}));
                });
            } else {
                const auto pixels = preparePanorama(image, points);
                sample.live = gpuLiveness(mGpu->run(pixels, compute));
            }
            return sample;
        }
        sample.live = false;
    }
    compute();
    return sample;
}

std::optional<bool> Recognizer::checkLiveness(const Nv21Image& image,
                                              const Landmarks& points) const {
    if (!readyForUnlock()) return std::nullopt;
    const auto mono = monochrome(image.data, image.rotation, image.width, image.height, points);
    if (!mono || !std::isfinite(*mono) || *mono < 0) return std::nullopt;
    if (*mono > .5f) return false;
    auto logits = panoramaLogits(mPanorama, preparePanorama(image, points));
    if (!logits || !std::isfinite((*logits)[0] - (*logits)[1])) return std::nullopt;
    return panoramaScore(*logits) <= .5f;
}

bool alignFace(const uint8_t* gray, size_t bytes, int width, int height, size_t stride,
               const Landmarks& points, Crops& crops) {
    if (!gray || width < 2 || height < 2 || stride < static_cast<size_t>(width) ||
        bytes < static_cast<size_t>(width) || (bytes - width) / stride < size_t(height - 1)) {
        return false;
    }
    auto inside = [&](int tag) {
        const auto& p = points[tag];
        return p && p->x >= 0 && p->x < width && p->y >= 0 && p->y < height;
    };
    Point mean{};
    for (int tag : kFitTags) {
        if (!inside(tag)) return false;
        mean.x += (points[tag]->x - points[kFitTags[0]]->x) / 5;
        mean.y += (points[tag]->y - points[kFitTags[0]]->y) / 5;
    }
    for (int tag : kCropTags) {
        if (!inside(tag)) return false;
    }
    double xx = 0, xy = 0, energy = 0;
    constexpr double scale = .78198730945587;
    constexpr double scaleY = scale / ((kCanonical[0].y * scale + .5) * 2.42);
    for (size_t i = 0; i < 5; ++i) {
        const double x = (points[kFitTags[i]]->x - points[kFitTags[0]]->x) - mean.x;
        const double y = (points[kFitTags[i]]->y - points[kFitTags[0]]->y) - mean.y;
        const double u = kCanonical[i].x * scale;
        const double v = kCanonical[i].y * scaleY;
        xx += x * u + y * v;
        xy += y * u - x * v;
        energy += x * x + y * y;
    }
    const double det = xx * xx + xy * xy;
    if (!(det > 0)) return false;
    const double inv = energy / (256 * det);
    const double a = xx * inv, b = xy * inv;
    // Larger steps cannot map a full crop into the image. Bound fixed-point conversions.
    if (!(std::abs(a) <= width + double(height) && std::abs(b) <= width + double(height))) {
        return false;
    }
    // Keep the same transform for all six crops. Replicate the edge when
    // the context around an in-frame landmark extends beyond the image.
    for (size_t i = 0; i < crops.size(); ++i) {
        const Point center = *points[kCropTags[i]];
        const int direction = i < 3 ? 1 : -1;
        for (int row = 0; row < int(kCropSide); ++row) {
            const auto originX =
                    std::llrint((center.x - 56 * direction * a - (row - 56) * b) * 1024);
            const auto originY =
                    std::llrint((center.y - 56 * direction * b + (row - 56) * a) * 1024);
            for (int col = 0; col < int(kCropSide); ++col) {
                const auto x = originX + std::llrint(direction * col * a * 1024) + 16;
                const auto y = originY + std::llrint(direction * col * b * 1024) + 16;
                const int ix = std::clamp(x / 1024, 0LL, width - 2LL);
                const int iy = std::clamp(y / 1024, 0LL, height - 2LL);
                const int wx = std::clamp(x / 32 - 32LL * ix, 0LL, 32LL);
                const int wy = std::clamp(y / 32 - 32LL * iy, 0LL, 32LL);
                const auto* src = gray + size_t(iy) * stride + ix;
                const int top = src[0] * (32 - wx) + src[1] * wx;
                const int bottom = src[stride] * (32 - wx) + src[stride + 1] * wx;
                crops[i][row * kCropSide + col] = (top * (32 - wy) + bottom * wy + 512) / 1024;
            }
        }
    }
    return true;
}

namespace {

std::optional<float> squaredDistance(const Embedding& left, const Embedding& right, size_t count) {
    // Round each intermediate result to binary32 to match the reference score.
#pragma clang fp contract(off)
    float sum = 0;
    bool leftHasSignal = false;
    bool rightHasSignal = false;
    for (size_t i = 0; i < count; ++i) {
        float delta = left[i] - right[i];
        sum += delta * delta;
        leftHasSignal |= left[i] != 0;
        rightHasSignal |= right[i] != 0;
    }
    if (!std::isfinite(sum) || !leftHasSignal || !rightHasSignal) return std::nullopt;
    return sum;
}

// FaceCompare uses the first output head for a full face. The detector
// requires both mouth corners in frame, so never retry with the partial head.
bool matchesFullFace(const Embedding& left, const Embedding& right) {
#pragma clang fp contract(off)
    const auto distance = squaredDistance(left, right, left.size() / 2);
    if (!distance) return false;
    const float exponent = *distance * .001563683385f - 4.099357605f;
    if (exponent >= 0) return false;  // Scores at or below 50 cannot match.
    const float score = 100. / (1. + std::exp(double(exponent)));
    return score >= 76.f;
}

}  // namespace

std::optional<float> similarity(const Embedding& left, const Embedding& right) {
#pragma clang fp contract(off)
    const auto distance = squaredDistance(left, right, left.size());
    if (!distance) return std::nullopt;
    float exponent = *distance * .000854682759382f - 3.73696565628f;
    if (exponent >= 89.f) return 0.f;
    return 100.f / (1.f + std::exp(exponent));
}

namespace {

struct Key {
    uint8_t bytes[32];
    ~Key() { OPENSSL_cleanse(bytes, sizeof(bytes)); }
};
struct Record {
    uint8_t nonce[12], ciphertext[sizeof(Embedding)], tag[16];
};

bool readExact(const std::string& path, void* buf, size_t size) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && !(st.st_mode & 0077) &&
              st.st_uid == geteuid() && st.st_size == static_cast<off_t>(size) &&
              read(fd, buf, size) == static_cast<ssize_t>(size);
    close(fd);
    return ok;
}

bool create(const std::string& path, const void* buf, size_t size) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    bool ok = write(fd, buf, size) == static_cast<ssize_t>(size) && fsync(fd) == 0;
    if (close(fd) != 0 || !ok) {
        unlink(path.c_str());
        return false;
    }
    return true;
}

bool cryptRecord(bool seal, int user, int id, const Key& key, Record& record, Embedding& value) {
    const int32_t aad[] = {1, user, id};
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        EVP_CIPHER_CTX_free);
    auto* raw = reinterpret_cast<uint8_t*>(value.data());
    uint8_t tail[EVP_MAX_BLOCK_LENGTH];
    int n = 0;
    if (!ctx ||
        EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.bytes, record.nonce, seal) !=
                1 ||
        EVP_CipherUpdate(ctx.get(), nullptr, &n, reinterpret_cast<const uint8_t*>(aad),
                         sizeof(aad)) != 1 ||
        EVP_CipherUpdate(ctx.get(), seal ? record.ciphertext : raw, &n,
                         seal ? raw : record.ciphertext, sizeof(value)) != 1 ||
        n != int(sizeof(value)))
        return false;
    if (!seal &&
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, sizeof(record.tag), record.tag) != 1)
        return false;
    if (EVP_CipherFinal_ex(ctx.get(), tail, &n) != 1 || n != 0) return false;
    return !seal || EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, sizeof(record.tag),
                                        record.tag) == 1;
}

}  // namespace

bool EyeCheck::accept(float leftClosed, float rightClosed, bool enrolling) {
    // Require both eyes open for enrollment and at least one for authentication.
    // Skip the first valid frame after a failed check.
    constexpr float limit = .194f;
    const auto valid = [](float v) { return v >= 0 && v <= 1; };
    if (!valid(leftClosed) || !valid(rightClosed) ||
        (enrolling ? std::max(leftClosed, rightClosed) : std::min(leftClosed, rightClosed)) >
                limit) {
        mRecovering = true;
        return false;
    }
    if (!mRecovering) return true;
    mRecovering = false;
    return false;
}

std::string TemplateStore::path(int user, int id) const {
    return mDir + "/face-" + std::to_string(user) + "-" + std::to_string(id);
}

std::optional<int> TemplateStore::save(int user, const Embedding& embedding) const {
    if (user < 0 || !similarity(embedding, embedding)) return std::nullopt;
    Key key{};
    const auto keyPath = mDir + "/key";
    if (!readExact(keyPath, key.bytes, sizeof(key.bytes)) &&
        (RAND_bytes(key.bytes, sizeof(key.bytes)) != 1 ||
         !create(keyPath, key.bytes, sizeof(key.bytes))))
        return std::nullopt;
    Record record{};
    int id;
    if (RAND_bytes(record.nonce, sizeof(record.nonce)) != 1 ||
        RAND_bytes(reinterpret_cast<uint8_t*>(&id), sizeof(id)) != 1)
        return std::nullopt;
    id &= INT32_MAX;
    Embedding value = embedding;
    bool ok = id > 0 && cryptRecord(true, user, id, key, record, value);
    OPENSSL_cleanse(value.data(), sizeof(value));
    if (!ok || !create(path(user, id), &record, sizeof(record))) return std::nullopt;
    return id;
}

bool TemplateStore::load(int user, int id, Embedding& embedding) const {
    Key key{};
    Record record{};
    if (user >= 0 && id > 0 && readExact(path(user, id), &record, sizeof(record)) &&
        readExact(mDir + "/key", key.bytes, sizeof(key.bytes)) &&
        cryptRecord(false, user, id, key, record, embedding) && similarity(embedding, embedding))
        return true;
    OPENSSL_cleanse(embedding.data(), sizeof(embedding));
    return false;
}

bool TemplateStore::remove(int user, int id) const {
    return user >= 0 && id > 0 && (unlink(path(user, id).c_str()) == 0 || errno == ENOENT);
}

namespace {

// Enrollment compares both output heads together.
constexpr float kEnrollmentMatch = 90.f;

FaceShape enrollmentShape(const Landmarks& points) {
    // Include the two eye centers and the mouth center in the motion check.
    FaceShape shape{};
    static_assert(std::size(kTags) + 3 == shape.size());
    size_t i = 0;
    for (int tag : kTags) shape[i++] = *points[tag];
    for (int tag : {36, 52, 98}) shape[i++] = *points[tag];
    return shape;
}

bool stableForEnrollment(const FaceShape& first, const FaceShape& second, const FaceShape& last) {
    // Measure the mean horizontal and vertical span in preview pixels across all three frames.
    constexpr double kMaxMotion = 20;
    double motion = 0;
    for (size_t i = 0; i < first.size(); ++i) {
        const auto [left, right] = std::minmax({first[i].x, second[i].x, last[i].x});
        const auto [top, bottom] = std::minmax({first[i].y, second[i].y, last[i].y});
        motion += (right - left) + (bottom - top);
    }
    return motion < kMaxMotion * first.size();
}

FaceBounds faceBounds(const Nv21Image& image, const Landmarks& points) {
    const auto sensor = image.sensorImage();
    FaceBounds bounds{sensor.width, sensor.height, 0, 0};
    for (int tag : kTags) {
        const auto p = image.sensorPoint(*points[tag]);
        bounds.left = std::min(bounds.left, int(p.x));
        bounds.top = std::min(bounds.top, int(p.y));
        bounds.right = std::max(bounds.right, int(p.x) + 1);
        bounds.bottom = std::max(bounds.bottom, int(p.y) + 1);
    }
    return bounds;
}

AcquiredInfo checkPreview(int w, int h, const Landmarks& points) {
    const int side = std::min(w, h);
    const int x = (w - side) / 2, y = (h - side) / 2;
    // Mirror horizontal guidance to match the square enrollment preview.
    for (int tag : kTags) {
        const auto& p = *points[tag];
        if (p.x < x) return AcquiredInfo::FACE_TOO_RIGHT;
        if (p.x >= x + side) return AcquiredInfo::FACE_TOO_LEFT;
        if (p.y < y) return AcquiredInfo::FACE_TOO_HIGH;
        if (p.y >= y + side) return AcquiredInfo::FACE_TOO_LOW;
    }
    return AcquiredInfo::GOOD;
}

// Re-extract from a small crop of the same sensor frame before committing a template.
bool verifyCrop(const Recognizer& recognizer, const Nv21Image& image, const Landmarks& points,
                const FaceBounds& bounds, const Embedding& feature) {
    constexpr int size = 144;
    const auto sensor = image.sensorImage();
    const int width = bounds.right - 1 - bounds.left;
    const int span = std::min({width * 3 / 2, sensor.width, sensor.height});
    if (span < 4) return false;
    const int half = (span - 1) / 2, side = 2 * half;
    const int x =
            std::clamp((bounds.left + bounds.right - 1) / 2 - half, 0, sensor.width - 1 - side);
    const int y =
            std::clamp((bounds.top + bounds.bottom - 1) / 2 - half, 0, sensor.height - 1 - side);
    Landmarks scaled{};
    for (size_t i = 0; i < points.size(); ++i) {
        if (!points[i]) continue;
        const auto p = image.sensorPoint(*points[i]);
        scaled[i] = Point{(p.x - x) * size / side, (p.y - y) * size / side};
    }

    std::array<uint8_t, size * size> gray;
    auto store = [&](int u, int v, const auto& pixel) {
        const auto [b, g, r] = pixel;
        gray[v * size + u] = ((25 * b + 129 * g + 66 * r + 128) >> 8) + 16;
    };
    if (!resizeBgr(sensor, x, y, side, side, size, size, store)) return false;
    auto check = recognizer.extract(gray.data(), gray.size(), size, size, size, scaled);
    OPENSSL_cleanse(gray.data(), gray.size());
    if (!check) return false;
    const auto score = similarity(*check, feature);
    OPENSSL_cleanse(check->data(), sizeof(*check));
    return score && *score >= kEnrollmentMatch;
}

bool validAngle(int angle) {
    return angle == 0 || angle == 90 || angle == 180 || angle == 270;
}

}  // namespace

Engine::Engine(const Recognizer& recognizer, const std::string& directory)
    : mRecognizer(recognizer), mStore(directory) {}

Engine::~Engine() {
    cancel();
}

void Engine::resetSamples() {
    OPENSSL_cleanse(mReference.data(), sizeof(mReference));
    OPENSSL_cleanse(mSecond.data(), sizeof(mSecond));
    OPENSSL_cleanse(mShapes.data(), sizeof(mShapes));
    mRetryUntil = {};
    mSamples = 0;
}

void Engine::cancel() {
    resetSamples();
    mEnrollAfter = {};
    mEyes = {};
    mLiveness = {};
    mOp = Operation::Idle;
}

void Engine::setUser(int user) {
    cancel();
    mUser = user;
}

bool Engine::init() {
    return mUser >= 0 && mRecognizer.readyForUnlock();
}

std::optional<Error> Engine::beginEnroll(int angle) {
    cancel();
    if (!init() || !validAngle(angle)) return Error::UNABLE_TO_PROCESS;
    mAngle = angle;
    mOp = Operation::Enroll;
    // Let the preview settle before collecting samples, as in the stock enrollment client.
    mEnrollAfter = std::chrono::steady_clock::now() + std::chrono::milliseconds(1800);
    return std::nullopt;
}

std::optional<Error> Engine::beginAuthenticate(int angle, bool attention, int id) {
    cancel();
    if (!init() || !validAngle(angle) || attention) return Error::UNABLE_TO_PROCESS;
    if (!mStore.load(mUser, id, mReference)) return Error::REENROLL_REQUIRED;
    mAngle = angle;
    mOp = Operation::Authenticate;
    return std::nullopt;
}

Engine::Result Engine::enroll(const Frame& frame) {
    if (mOp != Operation::Enroll) return {.error = Error::UNABLE_TO_PROCESS};
    return process(frame);
}

Engine::Result Engine::authenticate(const Frame& frame) {
    if (mOp != Operation::Authenticate) return {.error = Error::UNABLE_TO_PROCESS};
    return process(frame);
}

Engine::Result Engine::process(const Frame& frame) {
    if (!frame.nv21 || frame.width < 64 || frame.height < 64 || frame.width > 4096 ||
        frame.height > 4096 || frame.width % 2 || frame.height % 2 ||
        frame.bytes < size_t(frame.width) * frame.height * 3 / 2) {
        cancel();
        return {.error = Error::UNABLE_TO_PROCESS};
    }
    using Clock = std::chrono::steady_clock;
    const bool enrolling = mOp == Operation::Enroll;
    if (enrolling && Clock::now() <= mEnrollAfter) return {};

    const int w = mAngle % 180 ? frame.height : frame.width;
    const int h = mAngle % 180 ? frame.width : frame.height;
    const Nv21Image image{frame.nv21, w, h, mAngle / 90};
    std::vector<uint8_t> gray(w * h);
    for (int y = 0; y < h; ++y)
        for (int x = 0; x < w; ++x) gray[y * w + x] = image.data[image.index(x, y)];

    // The deadline covers gaps between frames, not time spent running the networks.
    const bool expired = mSamples && Clock::now() >= mRetryUntil;
    if (expired) resetSamples();
    std::optional<FaceBounds> meter;
    auto reject = [&](AcquiredInfo info, bool compared = false) {
        const int remaining = (expired || mSamples) ? 3 : -1;
        if (enrolling) resetSamples();
        return Result{.info = info, .remaining = remaining, .compared = compared, .meter = meter};
    };
    DetectionIssue issue;
    auto obs = mRecognizer.detect(gray.data(), gray.size(), w, h, &issue, image.rotation);
    if (!obs) {
        if (issue == DetectionIssue::Outside) return reject(AcquiredInfo::TOO_CLOSE);
        if (issue == DetectionIssue::Ambiguous) return reject(AcquiredInfo::INSUFFICIENT);
        return reject(AcquiredInfo::NOT_DETECTED);
    }
    if (!(obs->confidence >= .97f)) return reject(AcquiredInfo::NOT_DETECTED);
    const auto& points = obs->points;
    const auto bounds = faceBounds(image, points);
    if (!enrolling) meter = bounds;
    const auto left = *points[36], right = *points[52];
    if (right.x - left.x < w * .07 ||
        std::hypot(points[49]->x - points[32]->x, points[49]->y - points[32]->y) < 55)
        return reject(AcquiredInfo::TOO_FAR);
    if (std::abs(left.y - right.y) > (right.x - left.x) * .35)
        return reject(AcquiredInfo::ROLL_TOO_EXTREME);

    if (enrolling) {
        auto pose = mRecognizer.pose(gray.data(), w, h, points);
        if (!pose) return reject(AcquiredInfo::INSUFFICIENT);
        if (std::abs(pose->yaw) > 8) return reject(AcquiredInfo::PAN_TOO_EXTREME);
        if (std::abs(pose->pitch) > 13) return reject(AcquiredInfo::TILT_TOO_EXTREME);
        const auto light = measureLight(image, points).status();
        if (light != AcquiredInfo::GOOD) return reject(light);
        auto blur = mRecognizer.blurriness(image, points);
        if (!blur || !(*blur >= 0 && *blur <= 1)) return reject(AcquiredInfo::INSUFFICIENT);
        if (*blur >= .7) return reject(AcquiredInfo::TOO_MUCH_MOTION);
        if (frame.hasPreview) {
            const auto info = checkPreview(w, h, points);
            if (info != AcquiredInfo::GOOD) return reject(info);
        }
    }
    if (!obs->visibility.clear()) return reject(AcquiredInfo::FACE_OBSCURED);
    if (!mEyes.accept(obs->leftClosed, obs->rightClosed, enrolling))
        return reject(AcquiredInfo::POOR_GAZE);

    auto [value, live] = mRecognizer.analyze(image, gray, points);
    if (!value) return reject(AcquiredInfo::INSUFFICIENT);
    if (!live.has_value()) live = mRecognizer.checkLiveness(image, points);
    if (!enrolling) {
        const bool matched = matchesFullFace(*value, mReference);
        if (!mLiveness.accept(live.value_or(false), matched)) {
            return reject(matched ? AcquiredInfo::INSUFFICIENT : AcquiredInfo::TOO_DIFFERENT, true);
        }
        cancel();
        return {.info = AcquiredInfo::GOOD, .remaining = 0, .done = true, .compared = true};
    }

    if (!live.value_or(false)) return reject(AcquiredInfo::INSUFFICIENT);
    if ((mSamples && similarity(*value, mReference).value_or(0) < kEnrollmentMatch) ||
        (mSamples == 2 && similarity(*value, mSecond).value_or(0) < kEnrollmentMatch)) {
        return reject(AcquiredInfo::TOO_DIFFERENT);
    }
    const auto shape = enrollmentShape(points);
    mRetryUntil = Clock::now() + std::chrono::seconds(1);
    if (mSamples < 2) {
        mShapes[mSamples] = shape;
        (mSamples ? mSecond : mReference) = *value;
        ++mSamples;
        return {.info = AcquiredInfo::GOOD, .remaining = 3 - mSamples};
    }
    if (!stableForEnrollment(mShapes[0], mShapes[1], shape)) {
        // Slide the window only when all three frames agree on identity and liveness.
        mReference = mSecond;
        mSecond = *value;
        mShapes[0] = mShapes[1];
        mShapes[1] = shape;
        return {.info = AcquiredInfo::TOO_MUCH_MOTION, .remaining = 1};
    }
    if (!verifyCrop(mRecognizer, image, points, bounds, *value))
        return reject(AcquiredInfo::TOO_DIFFERENT);
    auto id = mStore.save(mUser, *value);
    Result result{.info = AcquiredInfo::GOOD, .remaining = 0, .done = true};
    if (id)
        result.faceId = *id;
    else
        result = {.error = Error::UNABLE_TO_PROCESS};
    cancel();
    return result;
}

bool Engine::endAuthenticate() {
    cancel();
    return true;
}

bool Engine::removeFace(int id) {
    cancel();
    return mStore.remove(mUser, id);
}

}  // namespace mg

namespace {

std::unique_ptr<mg::Recognizer> recognizer;

}  // namespace

EngineKind selectedEngine() {
    static const EngineKind kind = [] {
        ZipArchiveHandle zip = nullptr;
        if (OpenArchive(kResources, &zip) != 0) {
            CloseArchive(zip);
            return EngineKind::Unavailable;
        }
        ZipEntry64 entry{};
        auto has = [&](const char* name) { return FindEntry(zip, name, &entry) == 0; };
        ZipEntry64 modelEntry{};
        bool detector = FindEntry(zip, "res/raw/megviifacepp_model", &modelEntry) == 0;
        ZipEntry64 panoramaEntry{};
        bool panorama = FindEntry(zip, "res/raw/panorama_mgb", &panoramaEntry) == 0;
        bool dex = has(st::kDexEntry);
        if (detector || panorama) {
            if (detector && panorama && modelEntry.uncompressed_length == 20876650 &&
                panoramaEntry.uncompressed_length == 8963965) {
                std::string model(modelEntry.uncompressed_length, '\0');
                std::string resource(panoramaEntry.uncompressed_length, '\0');
                if (ExtractToMemory(zip, &modelEntry, reinterpret_cast<uint8_t*>(model.data()),
                                    model.size()) == 0 &&
                    ExtractToMemory(zip, &panoramaEntry,
                                    reinterpret_cast<uint8_t*>(resource.data()),
                                    resource.size()) == 0) {
                    recognizer = mg::Recognizer::loadForUnlock(model, resource);
                }
            }
            CloseArchive(zip);
            return recognizer ? EngineKind::MG : EngineKind::Unavailable;
        }
        CloseArchive(zip);
        return dex ? EngineKind::ST : EngineKind::Unavailable;
    }();
    return kind;
}

void AuthEngine::setCmdline(char* cmdline, size_t size) {
    st::Engine::setCmdline(cmdline, size);
}

AuthEngine::AuthEngine() {
    switch (selectedEngine()) {
        case EngineKind::MG:
            mBackend = std::make_unique<mg::Engine>(*recognizer, "/data/vendor/face/mg_auth");
            break;
        case EngineKind::ST:
            mBackend = std::make_unique<st::Engine>();
            break;
        case EngineKind::Unavailable:
            LOG(ERROR) << "Missing or incomplete face resources";
            break;
    }
}

bool AuthEngine::init() {
    return mBackend && mBackend->init();
}

std::optional<Error> AuthEngine::beginEnroll(int angle) {
    return mBackend->beginEnroll(angle);
}

AuthEngine::Result AuthEngine::enroll(const Frame& frame) {
    return mBackend->enroll(frame);
}

std::optional<Error> AuthEngine::beginAuthenticate(int angle, bool attention, int id) {
    return mBackend->beginAuthenticate(angle, attention, id);
}

AuthEngine::Result AuthEngine::authenticate(const Frame& frame) {
    return mBackend->authenticate(frame);
}

bool AuthEngine::endAuthenticate() {
    return mBackend->endAuthenticate();
}

bool AuthEngine::removeFace(int id) {
    return mBackend && mBackend->removeFace(id);
}

}  // namespace aidl::android::hardware::biometrics::face
