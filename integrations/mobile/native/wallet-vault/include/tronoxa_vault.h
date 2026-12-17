#ifndef TRONOXA_VAULT_H
#define TRONOXA_VAULT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Private API for native UI and bootstrap. No Expo/React module exports these calls.
   Each native input owns one draft. Calls on a draft must be serialized and
   it must be freed when its owner is disposed. Input bytes are borrowed. */
typedef struct VaultDraft VaultDraft;
typedef enum { TV_OK, TV_INVALID, TV_PATH, TV_CORRUPT, TV_ADDRESS_MISMATCH,
  TV_DUPLICATE_ADDRESS, TV_DUPLICATE_NAME, TV_UNAVAILABLE, TV_MIGRATION_CONFLICT,
  TV_STALE } VaultStatus;
VaultDraft *tv_draft_new(uint32_t kind); /* 0: recovery phrase, 1: private key */
void tv_draft_free(VaultDraft *draft);
int32_t tv_draft_edit(VaultDraft *draft, const uint8_t *input, size_t length);
/* Validation of the current recovery phrase, without deriving account keys. Positions
   are one-based; the first invalid_count entries are meaningful. Flags use 0 or 1.
   A draft accepts at most 4096 UTF-8 bytes, hence at most 2048 separate words. */
typedef struct {
  uint64_t revision;
  uint32_t word_count, invalid_count, valid_length, valid, suggestion_count;
  uint16_t invalid_positions[2048];
} TvImportFeedback;
int32_t tv_draft_feedback(const VaultDraft *draft, TvImportFeedback *out);
/* For the native suggestions control only. Returns a NUL-terminated English
   dictionary completion (9 bytes of capacity suffice).
   Use indices [0, suggestion_count) and the revision from this same draft.
   After an edit, old revisions return TV_STALE and an empty output string. */
int32_t tv_draft_suggestion(const VaultDraft *draft, uint64_t revision, uint32_t index,
                           uint8_t *out, size_t capacity);
/* Writes a 34-byte TRON address and a trailing NUL into an output buffer of at least 35 bytes.
   A successful preview selects this exact path in this draft. */
int32_t tv_draft_select(VaultDraft *draft, uint32_t child, uint8_t *address, size_t capacity);
/* Same address and capacity as select, without changing the path approved for commit. */
int32_t tv_draft_address(const VaultDraft *draft, uint32_t child, uint8_t *address, size_t capacity);
/* Keys below are exactly 32 bytes supplied by the device adapter. */
int32_t tv_initialize_empty(const char *directory, const uint8_t *key);
int32_t tv_migrate_v1(const char *directory, const uint8_t *key, const uint8_t *snapshot, size_t length);
int32_t tv_migrate_v2(const char *directory, const uint8_t *key, const uint8_t *old_key,
                     const uint8_t *envelope, size_t length);
int32_t tv_draft_commit(VaultDraft *draft, const char *directory, const uint8_t *key,
                       const char *id, const char *name, const char *created_at);
/* One snapshot of the ordered opaque walletIds and nullable activeWalletId.
   On success, copy/parse the UTF-8 JSON, then free once with tv_catalog_free.
   Do not modify the allocation. On error *out_json is NULL. */
int32_t tv_account_catalog(const char *directory, const uint8_t *key, char **out_json);
void tv_catalog_free(char *json);
/* Public projection {wallets,activeWalletId}, with only WalletAccount fields.
   Free JSON with tv_catalog_free. Mutations contain public fields only. */
int32_t tv_wallet_metadata(const char *directory,const uint8_t *key,char **out_json);
int32_t tv_wallet_mutate(const char *directory,const uint8_t *key,const uint8_t *json,size_t length);
/* Private, authenticated native display only. Never register these as Expo/React
   methods. Purpose 0: authenticated export; 1: mnemonic backup/verification.
   The output owns length-delimited UTF-8, NOT NUL-terminated. Do not copy the
   struct or alter either field. Release once to erase the native allocation. */
typedef struct { uint8_t *data; size_t len; } TvSecretBytes;
int32_t tv_native_reveal(const char *directory,const uint8_t *key,const uint8_t *id,size_t id_len,
                         uint32_t purpose,TvSecretBytes *out);
void tv_secret_free(TvSecretBytes *out);
/* Private bootstrap check of a surviving legacy record before retiring it. */
int32_t tv_verify_legacy_secret(const char *directory,const uint8_t *key,const uint8_t *id,size_t id_len,
                                const uint8_t *secret,size_t secret_len);
/* Store-owned review flow only. Select network from native configuration:
   0 TRON mainnet, 1 BSC 56, 2 BSC 97, 3 TRON Nile, 4 TRON Shasta.
   On success native UI must show the complete display_json (free via tv_catalog_free)
   and confirm on the original native handle. Serialize access; free on cancel,
   background, error or completion. No raw-digest or JS confirm method. */
typedef struct TvReview TvReview;
int32_t tv_review_prepare(const char *directory,const uint8_t *key,const uint8_t *id,size_t id_len,
                          uint32_t network,const uint8_t *unsigned_bytes,size_t length,TvReview **out,char **display_json);
int32_t tv_sponsorship_prepare(const char *directory,const uint8_t *key,const uint8_t *id,size_t id_len,
                               uint32_t network,const uint8_t *request,size_t length,TvReview **out,char **display_json);
int32_t tv_review_confirm(TvReview *review,const char *directory,const uint8_t *key,uint8_t *out_signature,size_t capacity);
void tv_review_free(TvReview *review);
/* ID arguments are length-delimited UTF-8, not NUL-terminated strings.
   Pass a NULL ID and zero length to clear the active selection. */
int32_t tv_account_select(const char *directory, const uint8_t *key,
                          const uint8_t *id, size_t id_len);
/* For the native receive renderer only. An exact match with the active ID is
   required. Use 43 bytes for either Base58 or legacy hex, including the NUL.
   A valid output buffer is cleared on error. */
int32_t tv_active_tron_address(const char *directory, const uint8_t *key,
                               const uint8_t *expected_id, size_t id_len,
                               uint8_t *out, size_t capacity);
#ifdef __cplusplus
}
#endif
#endif
