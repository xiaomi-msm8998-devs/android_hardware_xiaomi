/*
 * SPDX-FileCopyrightText: 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <aidl/android/hardware/biometrics/face/AcquiredInfo.h>
#include <aidl/android/hardware/biometrics/face/Error.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

namespace aidl::android::hardware::biometrics::face {

struct Frame {
    const uint8_t* nv21;
    int width;
    int height;
    size_t bytes;
    bool hasPreview = false;
};

// Coordinates in the unmirrored camera buffer, with exclusive right and bottom edges.
struct FaceBounds {
    int left, top, right, bottom;
};

class FaceBackend {
  public:
    struct Result {
        AcquiredInfo info = AcquiredInfo::UNKNOWN;
        int remaining = -1;
        bool done = false;
        bool compared = false;
        int faceId = -1;
        std::optional<Error> error = std::nullopt;
        std::optional<FaceBounds> meter = std::nullopt;
    };

    virtual ~FaceBackend() = default;
    virtual void setUser(int) {}
    virtual void cancel() {}
    virtual bool init() = 0;

    virtual std::optional<Error> beginEnroll(int sensorOrientation) = 0;
    virtual Result enroll(const Frame& frame) = 0;
    virtual std::optional<Error> beginAuthenticate(int sensorOrientation, bool requireAttention,
                                                   int faceId) = 0;
    virtual Result authenticate(const Frame& frame) = 0;
    virtual bool removeFace(int faceId) = 0;

    virtual bool endAuthenticate() { return true; }
};

enum class EngineKind { MG, ST, Unavailable };
EngineKind selectedEngine();

class AuthEngine {
  public:
    using Result = FaceBackend::Result;
    static constexpr int kEnrollFrames = 1;
    AuthEngine();
    static void setCmdline(char* cmdline, size_t size);
    void setUser(int user) {
        if (mBackend) mBackend->setUser(user);
    }
    void cancel() {
        if (mBackend) mBackend->cancel();
    }
    static bool supportsAttention() { return selectedEngine() == EngineKind::ST; }
    bool endAuthenticate();
    bool init();

    std::optional<Error> beginEnroll(int sensorOrientation);
    Result enroll(const Frame& frame);
    std::optional<Error> beginAuthenticate(int sensorOrientation, bool requireAttention,
                                           int faceId);
    Result authenticate(const Frame& frame);
    bool removeFace(int faceId);

  private:
    std::unique_ptr<FaceBackend> mBackend;
};

}  // namespace aidl::android::hardware::biometrics::face
