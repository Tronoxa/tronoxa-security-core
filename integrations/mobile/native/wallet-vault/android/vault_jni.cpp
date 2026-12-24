#include <jni.h>
#include <array>
#include <vector>
#include <cstdint>
#include <algorithm>
#include <cstring>
#include <limits>
#include "../include/tronoxa_vault.h"

namespace {
class Bytes {
public:
    Bytes(JNIEnv* env, jbyteArray source) {
        if (source == nullptr) return;
        auto length = env->GetArrayLength(source);
        data.resize(length);
        if (length > 0) env->GetByteArrayRegion(source, 0, length, reinterpret_cast<jbyte*>(data.data()));
    }
    Bytes(const Bytes&) = delete;
    ~Bytes() {
        volatile uint8_t* p = data.data();
        for (size_t i = 0; i < data.size(); ++i) p[i] = 0;
    }
    const uint8_t* key() const { return data.size() == 32 ? data.data() : nullptr; }
    const char* string() const {
        if (data.empty() || data.back() != 0 || std::find(data.begin(), data.end()-1, 0) != data.end()-1)
            return nullptr;
        return reinterpret_cast<const char*>(data.data());
    }
    const uint8_t* bytes() const { return data.data(); }
    size_t size() const { return data.size(); }
private:
    std::vector<uint8_t> data;
};

VaultDraft* draft(jlong handle) { return reinterpret_cast<VaultDraft*>(static_cast<uintptr_t>(handle)); }
}

#define VAULT_JNI(method) Java_com_tronoxa_walletvault_NativeVaultBindings_##method

extern "C" JNIEXPORT jlong JNICALL VAULT_JNI(newDraft)(JNIEnv*, jobject, jint kind) {
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(tv_draft_new(kind)));
}
extern "C" JNIEXPORT void JNICALL VAULT_JNI(release)(JNIEnv*, jobject, jlong handle) {
    tv_draft_free(draft(handle));
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(edit)(JNIEnv* env, jobject, jlong handle, jbyteArray input) {
    if (!input || env->GetArrayLength(input) > 4096) {
        tv_draft_edit(draft(handle), nullptr, 0);
        return TV_INVALID;
    }
    Bytes value(env,input);
    return tv_draft_edit(draft(handle), value.bytes(), value.size());
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(select)(JNIEnv* env, jobject, jlong handle, jint child, jbyteArray out) {
    if (!out || env->GetArrayLength(out) < 35 || child < 0) return TV_INVALID;
    std::array<uint8_t,35> address{};
    int status = tv_draft_select(draft(handle), child, address.data(), address.size());
    env->SetByteArrayRegion(out, 0, 35, reinterpret_cast<const jbyte*>(address.data()));
    return status;
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(initialize)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key) {
    Bytes path(env,dir), dataKey(env,key);
    return tv_initialize_empty(path.string(), dataKey.key());
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(address)(JNIEnv* env, jobject, jlong handle, jint child, jbyteArray out) {
    if (!out || env->GetArrayLength(out) != 35 || child < 0) return TV_INVALID;
    std::array<uint8_t,35> address{};
    int status = tv_draft_address(draft(handle), child, address.data(), address.size());
    if (status == TV_OK) env->SetByteArrayRegion(out, 0, 35, reinterpret_cast<const jbyte*>(address.data()));
    return status;
}
extern "C" JNIEXPORT jlongArray JNICALL VAULT_JNI(feedback)(JNIEnv* env, jobject, jlong handle) {
    TvImportFeedback feedback{};
    if (tv_draft_feedback(draft(handle), &feedback) != TV_OK || feedback.invalid_count > 2048) return nullptr;
    std::vector<jlong> fields = {static_cast<jlong>(feedback.revision), feedback.word_count,
        feedback.valid_length, feedback.valid, feedback.suggestion_count};
    fields.insert(fields.end(), feedback.invalid_positions, feedback.invalid_positions + feedback.invalid_count);
    auto out = env->NewLongArray(static_cast<jsize>(fields.size()));
    if (out) env->SetLongArrayRegion(out, 0, static_cast<jsize>(fields.size()), fields.data());
    return out;
}
extern "C" JNIEXPORT jstring JNICALL VAULT_JNI(suggestion)(JNIEnv* env, jobject, jlong handle,
                                                          jlong revision, jint index) {
    std::array<uint8_t,9> word{};
    if (index < 0 || tv_draft_suggestion(draft(handle), revision, index, word.data(), word.size()) != TV_OK)
        return nullptr;
    return env->NewStringUTF(reinterpret_cast<const char*>(word.data()));
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(migrate)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key,
                                                      jbyteArray oldKey, jbyteArray envelope) {
    Bytes path(env,dir), dataKey(env,key), previous(env,oldKey), sealed(env,envelope);
    return tv_migrate_v2(path.string(), dataKey.key(), previous.key(), sealed.bytes(), sealed.size());
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(commit)(JNIEnv* env, jobject, jlong handle, jbyteArray dir,
        jbyteArray key, jbyteArray id, jbyteArray name, jbyteArray date) {
    Bytes path(env,dir), dataKey(env,key), walletId(env,id), walletName(env,name), created(env,date);
    return tv_draft_commit(draft(handle), path.string(), dataKey.key(), walletId.string(), walletName.string(), created.string());
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(migrateLegacy)(JNIEnv* env, jobject, jbyteArray dir,
                                                            jbyteArray key, jbyteArray snapshot) {
    Bytes path(env,dir), dataKey(env,key), plain(env,snapshot);
    return tv_migrate_v1(path.string(), dataKey.key(), plain.bytes(), plain.size());
}

extern "C" JNIEXPORT jbyteArray JNICALL VAULT_JNI(catalog)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key) {
    Bytes path(env, dir), dataKey(env, key);
    char* json = nullptr;
    if (tv_account_catalog(path.string(), dataKey.key(), &json) != TV_OK || !json) return nullptr;
    const size_t length = std::strlen(json);
    jbyteArray out = nullptr;
    if (length <= static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        out = env->NewByteArray(static_cast<jsize>(length));
        if (out) env->SetByteArrayRegion(out, 0, static_cast<jsize>(length), reinterpret_cast<const jbyte*>(json));
    }
    tv_catalog_free(json);
    return out;
}

extern "C" JNIEXPORT jbyteArray JNICALL VAULT_JNI(metadata)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key) {
    Bytes path(env, dir), dataKey(env, key);
    char* json = nullptr;
    if (tv_wallet_metadata(path.string(), dataKey.key(), &json) != TV_OK || !json) return nullptr;
    const size_t size = std::strlen(json);
    jbyteArray out = nullptr;
    if (size <= static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        auto n = static_cast<jsize>(size);
        out = env->NewByteArray(n);
        if (out) env->SetByteArrayRegion(out, 0, n, reinterpret_cast<const jbyte*>(json));
    }
    tv_catalog_free(json);
    return out;
}

extern "C" JNIEXPORT jint JNICALL VAULT_JNI(mutate)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key, jbyteArray cmd) {
    Bytes path(env, dir), dataKey(env, key), command(env, cmd);
    return tv_wallet_mutate(path.string(), dataKey.key(), command.bytes(), command.size());
}

extern "C" JNIEXPORT jbyteArray JNICALL VAULT_JNI(nativeDisplay)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key,
                                                                jbyteArray id, jint purpose) {
    Bytes path(env, dir), dataKey(env, key), wallet(env, id);
    TvSecretBytes display{};
    if (tv_native_reveal(path.string(), dataKey.key(), wallet.bytes(), wallet.size(), purpose, &display) != TV_OK) return nullptr;
    jbyteArray out = nullptr;
    if (display.len <= 4096 && display.data) {
        auto n = static_cast<jsize>(display.len);
        out = env->NewByteArray(n);
        if (out) env->SetByteArrayRegion(out, 0, n, reinterpret_cast<const jbyte*>(display.data));
    }
    tv_secret_free(&display);
    return out;
}

extern "C" JNIEXPORT jint JNICALL VAULT_JNI(selectAccount)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key,
                                                           jbyteArray id) {
    Bytes path(env, dir), dataKey(env, key), expected(env, id);
    if (id && expected.size() == 0) return TV_INVALID;
    return tv_account_select(path.string(), dataKey.key(), id ? expected.bytes() : nullptr, expected.size());
}

extern "C" JNIEXPORT jint JNICALL VAULT_JNI(verifyLegacySecret)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key,
                                                                jbyteArray id, jbyteArray secret) {
    Bytes path(env,dir), dataKey(env,key), wallet(env,id), old(env,secret);
    return tv_verify_legacy_secret(path.string(), dataKey.key(), wallet.bytes(), wallet.size(), old.bytes(), old.size());
}

extern "C" JNIEXPORT jobject JNICALL VAULT_JNI(prepareReview)(JNIEnv* env, jobject, jbyteArray dir,jbyteArray key,
        jbyteArray id,jint network,jbyteArray payload,jboolean sponsorship) {
    Bytes path(env,dir), dataKey(env,key), wallet(env,id), input(env,payload);
    TvReview* review = nullptr;
    char* json = nullptr;
    auto prepare = sponsorship ? tv_sponsorship_prepare : tv_review_prepare;
    int status = prepare(path.string(), dataKey.key(), wallet.bytes(), wallet.size(), network,
                         input.bytes(), input.size(), &review, &json);
    // The immutable review and its UTF-8 display travel together, never through React.
    if (status != TV_OK || !review || !json) {
        if (json) tv_catalog_free(json);
        if (review) tv_review_free(review);
        return nullptr;
    }
    const auto size = std::strlen(json);
    auto data = size && size <= 4 * 1024 * 1024 ? env->NewByteArray(static_cast<jsize>(size)) : nullptr;
    if (data) env->SetByteArrayRegion(data, 0, static_cast<jsize>(size), reinterpret_cast<const jbyte*>(json));
    tv_catalog_free(json);
    if (!data || env->ExceptionCheck()) {
        tv_review_free(review);
        return nullptr;
    }
    auto type = env->FindClass("com/tronoxa/walletvault/NativePreparedReview");
    auto constructor = type ? env->GetMethodID(type, "<init>", "(J[B)V") : nullptr;
    auto view = constructor ? env->NewObject(type, constructor, static_cast<jlong>(reinterpret_cast<uintptr_t>(review)), data) : nullptr;
    if (!view) tv_review_free(review);
    return view;
}
extern "C" JNIEXPORT void JNICALL VAULT_JNI(freeReview)(JNIEnv*, jobject,jlong handle) {
    tv_review_free(reinterpret_cast<TvReview*>(static_cast<uintptr_t>(handle)));
}
extern "C" JNIEXPORT jint JNICALL VAULT_JNI(confirmReview)(JNIEnv* env,jobject,jlong handle,jbyteArray dir,
                                                           jbyteArray key,jbyteArray out) {
    if (!out || env->GetArrayLength(out) != 65) return TV_INVALID;
    Bytes path(env,dir), dataKey(env,key);
    std::array<uint8_t,65> signature{};
    auto status = tv_review_confirm(reinterpret_cast<TvReview*>(static_cast<uintptr_t>(handle)), path.string(),
        dataKey.key(), signature.data(), signature.size());
    if (status == TV_OK) env->SetByteArrayRegion(out,0,65,reinterpret_cast<const jbyte*>(signature.data()));
    return status;
}

extern "C" JNIEXPORT jint JNICALL VAULT_JNI(activeTronAddress)(JNIEnv* env, jobject, jbyteArray dir, jbyteArray key,
                                                               jbyteArray id, jbyteArray out) {
    if (!out || env->GetArrayLength(out) != 43) return TV_INVALID;
    Bytes path(env, dir), dataKey(env, key), expected(env, id);
    std::array<uint8_t,43> address{};
    auto status = tv_active_tron_address(path.string(), dataKey.key(), expected.bytes(), expected.size(),
                                         address.data(), address.size());
    env->SetByteArrayRegion(out, 0, static_cast<jsize>(address.size()), reinterpret_cast<const jbyte*>(address.data()));
    return status;
}
