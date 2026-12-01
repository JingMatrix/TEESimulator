// The daemon <-> lib control channel, and the config-staging API the routers
// implement. The daemon resolves configuration against the live device and
// pushes it here over a root-only filesystem unix socket; the lib is a pure
// engine that never reads files, a clock, or package data.
//
// A push is applied as: teesim_cfg_begin(boot); add_profile() x N; commit(epoch).
// commit atomically swaps the live profile set and routing tables, so the
// AIBinder_transact / ioctl hooks keep serving the previous config until the
// instant the new one is ready.
#ifndef TEESIM_CONTROL_H
#define TEESIM_CONTROL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "teesim_km.h"  // TsDeviceIds

#ifdef __cplusplus
extern "C" {
#endif

// Device-wide verified-boot info. Same for every profile and frozen by the
// daemon (it feeds the KEK derivation), so blobs stay decryptable across reboots.
// verified_boot_state: 0 Verified, 1 SelfSigned, 2 Unverified, 3 Failed.
typedef struct {
  const uint8_t *verified_boot_key;
  size_t verified_boot_key_len;
  const uint8_t *verified_boot_hash;
  size_t verified_boot_hash_len;
  // The MODULE_HASH the daemon resolved for this device — keystore2's own getSupplementaryAttestationInfo
  // blob SHA-256'd, or the /apex/apex-info-list.xml reconstruction — to attach as Tag::MODULE_HASH on keys
  // we mint. NULL/0 when unavailable; the TA emits the tag only for KeyMint v4+ attestations regardless,
  // so an older-version profile never carries it.
  const uint8_t *module_hash;
  size_t module_hash_len;
  bool device_locked;
  int32_t verified_boot_state;
  bool strongbox_available;  // device can produce a real StrongBox-backed key; gates patch at that level
  int32_t attest_version_tee;        // harvested KeyMint HAL version at TEE (attestationVersion)
  int32_t attest_version_strongbox;  // harvested KeyMint HAL version at StrongBox (TEE value if broken)
  // Force a broken StrongBox, device-wide. A real device's two security levels are separately
  // provisioned secure elements with their own batch keys, and a batch certificate names the level
  // it belongs to (`title=TEE` on a factory-provisioned key — the keybox format — or `O=TEE` on an
  // RKP-issued one, against StrongBox for the other level). It issues every leaf it signs, so
  // serving StrongBox from a keybox provisioned for the TEE leaves one certificate whose issuer
  // names the TEE while its own attestation extension says StrongBox — which no hardware produces.
  //
  // With this set, target apps see a device whose StrongBox is unavailable: keystore2 answers
  // getSecurityLevel(STRONGBOX) with its own HARDWARE_TYPE_UNAVAILABLE (StrongBoxUnavailableException),
  // StrongBox keys they minted earlier become unreachable, and every kind of StrongBox key creation
  // is refused, so they fall back to the TEE. It overrides every profile's StrongBox keybox, since
  // the point is that no target app reaches the level at all. Other apps keep the real StrongBox.
  bool strongbox_force_broken;
} TsBootInfo;

// One fully-resolved profile from a config push. All strings/bytes are borrowed
// for the duration of the teesim_cfg_add_profile call only.
typedef struct {
  const char *id;
  const uint8_t *keybox;
  size_t keybox_len;
  // An optional SECOND keybox for this profile, used only by its StrongBox TA — a keybox
  // provisioned for StrongBox, so that level signs with a batch certificate of its own instead of
  // the TEE one above. NULL/0 when the profile has none, and the StrongBox TA then shares `keybox`
  // (what every version before this one did). Ignored while TsBootInfo::strongbox_force_broken is
  // set, which refuses the level outright.
  const uint8_t *keybox_strongbox;
  size_t keybox_strongbox_len;
  const char *mode;  // "patch" | "generation"; NULL defaults to generation
  int32_t security_level;  // 0 Software, 1 TEE, 2 StrongBox
  uint32_t os_version;
  uint32_t os_patchlevel;
  uint32_t vendor_patchlevel;
  uint32_t boot_patchlevel;
  const TsDeviceIds *ids;  // NULL if the profile provisions no device IDs
  const char *const *packages;  // for keystore2 name-match
  int n_packages;
  // Parallel to packages[]: the Android user each name is confined to (0 is the primary user, 10+ a
  // work profile or secondary user). An attestation application id names the package but never the
  // user, so this is what keeps user 0's copy of an app and a work profile's clone — different
  // callers, possibly in different profiles — from matching each other's name. NULL means "every
  // entry is user 0", the shape an older daemon pushed.
  const int32_t *package_users;
  const int32_t *uids;  // caller-uid match (may be shorter or longer than packages)
  int n_uids;
  // Parallel to uids[]: the package name behind each uid, or "" for a raw uid:N / auto-included one.
  // keystore1 rebuilds an attestation application id from it, since downstream of that hook the
  // caller's own is already gone. NULL means "no names known".
  const char *const *uid_packages;
  // The verified boot hash THIS profile attests, when it is not the device-wide one above: a value
  // the profile spoofs, or the one its RKP keybox states about the device it was provisioned for.
  // NULL/0 means "the device-wide hash". It is what the profile's attestations state as the root
  // of trust's hash; it does not enter the key-encryption key (kmr-ta builds that from the boot
  // key, state and lock flag alone), so blobs decrypt under every profile whatever their hashes.
  const uint8_t *verified_boot_hash;
  size_t verified_boot_hash_len;
} TsProfile;

// --- staging API, implemented by each router ---------------------------------

// Start a new staging generation with the device-wide boot info (copied).
void teesim_cfg_begin(const TsBootInfo *boot);
// Build one profile's TA and stage its routing. Returns false if the profile
// failed to build (e.g. a bad keybox); such a profile is skipped, its apps fall
// through to real hardware, and the rest of the push still applies.
bool teesim_cfg_add_profile(const TsProfile *p);
// Atomically swap the staged profile set live. Returns the number of profiles
// applied, or -1 on a hard failure. `err` receives a short message on failure.
int teesim_cfg_commit(uint64_t epoch, char *err, size_t err_len);

// Re-sign an existing key's real attestation leaf under profile `profile_id`'s keybox with its
// patched (locked/Verified) root of trust — patch mode applied to a key already stored in the
// keystore. `leaf`/`leaf_len` is the DER leaf, and `security_level` (0 Software, 1 TEE, 2 StrongBox)
// is the level that leaf's own attestation record reports: the re-signed leaf keeps that record, so
// it has to be signed by the keybox for THAT level or the result says StrongBox while its issuer
// says TEE. `sink` is invoked once per certificate of the resulting chain [patched leaf, keybox
// chain] with its DER bytes. Returns false if the profile is unknown, the profile has no keybox for
// that level, or the re-sign fails (the keystore1 interceptor, which has no patch mode, always
// returns false). Runs on the control thread, against the live profile set.
typedef void (*TsCertSink)(void *ctx, const uint8_t *der, size_t der_len);
bool teesim_cfg_resign(const char *profile_id, int32_t security_level, const uint8_t *leaf,
                       size_t leaf_len, TsCertSink sink, void *ctx);
// Which hook this lib is, for the hello message: "keymint" or "keystore1".
const char *teesim_hook_name(void);

// Snapshot the per-caller key-usage stats this lib has recorded since it loaded,
// as a malloc'd, NUL-terminated JSON ARRAY the caller must free(). Each element
// is one uid that has requested a key this boot:
//   [{"uid":N,"count":N,"lastBootMs":N,"pkg":"..."}]
// count is the cumulative generateKey requests from that uid, lastBootMs is the
// CLOCK_BOOTTIME (ms) of its most recent request, and pkg is a best-effort
// package hint (usually "" — the daemon resolves uid->package itself). The
// keymint router fills this in; the keystore1 router returns "[]" (out of scope).
// The daemon polls it via the control channel's getUsage request.
char *teesim_usage_json_alloc(void);

// The device Android API level (ro.build.version.sdk), or 0 if unknown. Shared so
// hooks can select release-specific wire formats — the legacy keystore1 interface
// shifted its transaction ordinals and grew finish()'s signature between 10 and 11.
int teesim_android_api(void);

// The set of remote_provisioning.*.rkp_only property names the user has deleted, pushed with each
// config (full replace; names borrowed for the call). It lets the keymint hook tell a genuine
// rkp_only=true — leave it, allow the lookup — from one a vendor .prop reasserted after a delete,
// which it notes for the daemon to re-delete. The keymint router stores it; keystore1 no-ops (RKP is
// a keystore2-only construct).
void teesim_cfg_set_rkp_deleted(const char *const *names, size_t n);

// Drain the rkp_only property names the hook saw reasserted (present while under a delete intent)
// since the last call, as a malloc'd NUL-terminated JSON array the caller must free() —
// ["remote_provisioning.tee.rkp_only"], or "[]" when none. The daemon polls this on the getUsage
// reply and re-deletes each live. The keymint router fills it; keystore1 returns "[]".
char *teesim_rkp_reassert_json_alloc(void);

// --- control server, implemented in common/control.cpp -----------------------

// Bind the control socket (its path lives in control.cpp), listen, and serve
// config pushes on a detached thread. Idempotent; safe to call once from entry().
void teesim_control_start(void);

#ifdef __cplusplus
}
#endif

#endif  // TEESIM_CONTROL_H
