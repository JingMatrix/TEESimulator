// Interceptor that redirects keystore2's KeyMint transactions to our local
// binder.
//
// keystore2 resolves and caches the KeyMint proxy at boot, before we are
// injected, so we cannot redirect at resolution time. Instead we PLT-hook
// AIBinder_transact: for a transaction on the real KeyMint proxy whose code is
// one we handle, we copy the request into a parcel bound to our local binder and
// dispatch it there. The local binder itself decides, per request, whether to
// simulate or forward to the real HAL, so this hook is deliberately dumb.

#include <aidl/android/hardware/security/keymint/IKeyMintDevice.h>
#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>

#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/system_properties.h>
#include <time.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

// The subsystem every line from this file is stamped with; see injector/include/logging.hpp.
#define LOG_SUB "km/hook"
#include "keymint_hook.h"
#include "logging.hpp"
#include "lsplt.hpp"

using aidl::android::hardware::security::keymint::IKeyMintDevice;

// Implemented in keymint_router.cpp.
// Returns the local device wrapping `real_binder`, and the level it settled on in `out_level`.
extern "C" AIBinder* teesim_router_new_device(int32_t security_level, AIBinder* real_binder,
                                              int32_t* out_level);
// True if the calling uid belongs to a live target profile (keymint_router.cpp).
extern "C" bool teesim_is_target_uid(int32_t uid);
// RKP-only delete-intent tracking (keymint_router.cpp): is this prop one the user deleted, and note
// that we saw it live again so the daemon re-deletes it.
extern "C" bool teesim_rkp_is_delete_intent(const char* name);
extern "C" void teesim_rkp_note_reassert(const char* name);
// True when StrongBox is forced broken and `uid` belongs to a live target profile
// (keymint_router.cpp).
extern "C" bool teesim_strongbox_hidden_for(int32_t uid);

namespace {

binder_status_t (*real_transact)(AIBinder*, transaction_code_t, AParcel**, AParcel**,
                                 binder_flags_t) = nullptr;

// Marks the current thread as forwarding into the real HAL, so we let those
// transactions pass straight through.
thread_local bool tls_forwarding = false;

std::mutex g_mu;
// Real KeyMint proxy -> our local device wrapping it. A nullptr value is a NEGATIVE cache ("do not
// wrap this proxy", i.e. a SOFTWARE-level km_compat device) so we neither re-probe its
// getHardwareInfo nor rebuild a device on every transact. Keyed on the raw proxy pointer, which is
// safe because keystore2 caches its per-level KeyMint devices for the process lifetime, so the
// pointer is stable and never reallocated (the negative cache relies on this too).
std::map<AIBinder*, AIBinder*> g_local_for_proxy;

// Our own local devices (the non-null values of g_local_for_proxy). IsKeyMintProxy matches any local
// IKeyMintDevice by descriptor, and our own TeesimKeyMintDevice is one, so IsKeyMintProxy excludes
// anything in this set. (Redirect dispatches our device through real_transact — the unhooked LSPlt
// backup — so it never re-enters the hook; forwarding recursion is prevented by tls_forwarding, not
// this set. This is a guard against any other caller transacting our device through the hooked symbol.)
//
// Guarded by a SEPARATE mutex, not g_mu: LocalFor holds g_mu across teesim_router_new_device, which
// makes a blocking getHardwareInfo IPC into the real HAL, while IsOurDevice runs on the transact hot
// path — one shared lock would stall every handled transact behind device construction. Lock order is
// always g_mu -> g_our_mu (IsOurDevice takes g_our_mu alone; LocalFor takes g_mu, then g_our_mu).
std::mutex g_our_mu;
std::set<AIBinder*> g_our_devices;
// The real StrongBox KeyMint proxies keystore2 holds (normally one). Guarded by g_our_mu, so the
// transact hot path can ask without g_mu (see the lock-order note above).
std::set<AIBinder*> g_strongbox_proxies;

bool IsStrongBoxProxy(AIBinder* proxy) {
  std::lock_guard<std::mutex> lk(g_our_mu);
  return g_strongbox_proxies.count(proxy) != 0;
}

// True if `binder` is a TeesimKeyMintDevice we created.
bool IsOurDevice(AIBinder* binder) {
  std::lock_guard<std::mutex> lk(g_our_mu);
  return g_our_devices.count(binder) != 0;
}

bool IsHandled(transaction_code_t code) {
  switch (code) {
    case 3:   // generateKey
    case 4:   // importKey
    case 5:   // importWrappedKey
    case 6:   // upgradeKey
    case 7:   // deleteKey
    case 10:  // begin
    case 13:  // convertStorageKeyToEphemeral
    case 14:  // getKeyCharacteristics
      return true;
    default:
      return false;
  }
}

// Identity check for the KeyMint binder keystore2 transacts. We match on the class descriptor alone
// and do not require AIBinder_isRemote, so we catch KeyMint whether it is remote or in-process:
//
//   - Native KeyMint HAL: keystore2's TrustedEnvironment/StrongBox proxy is a remote binder.
//   - Legacy Keymaster (keymaster@4.x) backend: keystore2 has no native KeyMint, so per security level
//     it holds an in-process km_compat IKeyMintDevice (getKeyMintDevice) — stored directly (keymaster
//     4.0/4.1) or behind a BacklevelKeyMintWrapper (downlevel). Either way the binder that reaches
//     AIBinder_transact is a local proxy (isRemote==false).
//
// The SOFTWARE level is excluded by level, not here: keystore2 serves SecurityLevel::SOFTWARE from an
// in-process km_compat device on every device, and teesim_router_new_device returns nullptr for it
// (LocalFor caches that), so the software leg is never wrapped. See that function.
//
// The descriptor also matches our own local TeesimKeyMintDevice, so we exclude it (IsOurDevice). The
// descriptor is compared first, so the g_our_mu lookup runs only for actual IKeyMintDevice binders.
bool IsKeyMintProxy(AIBinder* binder) {
  const AIBinder_Class* clazz = AIBinder_getClass(binder);
  if (!clazz) return false;
  const char* desc = AIBinder_Class_getDescriptor(clazz);
  if (!desc || std::strcmp(desc, IKeyMintDevice::descriptor) != 0) return false;
  return !IsOurDevice(binder);
}

// What the RKP gate below decided on this thread, and for which uid. keystore2 resolves the
// remote-provisioning key on the app's own binder thread while it is still serving that app's
// generateKey, so the router can read this back and state, on the generateKey line itself, why the
// request did or did not arrive carrying a real attest key. "none" means the gate never ran on this
// thread — which is the answer whenever a request turns up with an attest key we never saw fetched.
thread_local const char* tls_rkp_verdict = "none";
thread_local int32_t tls_rkp_uid = -1;
// The request id the gate's own line carried, and when the verdict was recorded, so the router can
// say both which line this verdict came from and whether it is fresh enough to belong to the
// request in hand.
thread_local uint32_t tls_rkp_rid = 0;
thread_local uint64_t tls_rkp_at_ms = 0;

uint64_t NowMonoMs() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000u + static_cast<uint64_t>(ts.tv_nsec) / 1000000u;
}

// The framework RKP front-end keystore2 asks for a remote-provisioned attestation key. keystore2
// resolves it by calling IRemoteProvisioning.getRegistration on this binder; failing that transact
// makes keystore2 fall back to "no attest key" (get_attest_key_info -> Ok(None)) on a hybrid device,
// so it appends no real-hardware certificate chain to the key we mint.
bool IsRkpProvisioning(AIBinder* binder) {
  if (!AIBinder_isRemote(binder)) return false;
  const AIBinder_Class* clazz = AIBinder_getClass(binder);
  if (!clazz) return false;
  const char* desc = AIBinder_Class_getDescriptor(clazz);
  return desc && std::strcmp(desc, "android.security.rkp.IRemoteProvisioning") == 0;
}

// Read a security level's rkp_only property. Fills `raw` with the property's current value (empty
// string if unset) so our RKP-policy logging can report exactly what keystore2 and this guard see at
// decision time, and returns whether it is set to a truthy value ("true"/"1"). On such a level
// keystore2 has no batch key to fall back to, so denying its RKP lookup makes generateKey fail
// outright (get_attest_key_info returns Err instead of Ok(None)); there we must let the lookup
// through. We only ever READ the property — a global write would be an obvious detection point.
bool ReadRkpOnly(const char* name, char raw[PROP_VALUE_MAX]) {
  raw[0] = '\0';
  int n = __system_property_get(name, raw);
  return n > 0 && (std::strcmp(raw, "true") == 0 || std::strcmp(raw, "1") == 0);
}

// Log the device's remote-key-provisioning policy once, at install. These are the properties that
// decide whether our per-target RKP denial is safe: the two per-level rkp_only knobs keystore2 reads
// to pick its attestation-key source, plus enable_rkpd (whether the rkpd provisioner runs at all).
// Dumping the ground truth once makes every deny/NOT-denying decision below self-explanatory in a
// bug report — a reader can see what the guard is reacting to without guessing at the device state.
void LogRkpPolicySnapshot() {
  static const char* const kProps[] = {
      "remote_provisioning.tee.rkp_only",
      "remote_provisioning.strongbox.rkp_only",
      "persist.device_config.remote_key_provisioning_native.enable_rkpd",
  };
  for (const char* name : kProps) {
    char buf[PROP_VALUE_MAX] = {0};
    int n = __system_property_get(name, buf);
    LOGI("LogRkpPolicySnapshot: %s=%s", name, n > 0 ? buf : "<unset>");
  }
}

// Allocator for AParcel_readString: `length` includes the null terminator, or is -1 for a null string.
bool RkpStringAllocator(void* string_data, int32_t length, char** buffer) {
  char** out = static_cast<char**>(string_data);
  if (length < 0) {
    *out = nullptr;
    *buffer = nullptr;
    return true;
  }
  *out = static_cast<char*>(malloc(length));
  if (*out == nullptr) return false;
  *buffer = *out;
  return true;
}

// The instance part of an IRemotelyProvisionedComponent name. keystore2 asks for the
// interface-qualified instance its globals build for the security level —
// "android.hardware.security.keymint.IRemotelyProvisionedComponent/strongbox", never a bare
// "strongbox" — so the instance is whatever follows the last '/'.
const char* IrpcInstance(const char* name) {
  const char* slash = std::strrchr(name, '/');
  return slash ? slash + 1 : name;
}

// Which security level a getRegistration transact targets, read from its first argument — the
// IRemotelyProvisionedComponent name, whose instance is "strongbox" for StrongBox and "default" for
// TE. The interface header size is measured from a throwaway prepared transaction on the same binder,
// so no wire format is hardcoded; the input parcel's read position is saved and restored. `irpc_name`
// receives the name as read, so a bug report shows what the decision below was actually made on.
// Defaults to TE if unreadable.
bool GetRegIsStrongBox(AIBinder* binder, AParcel* in, std::string* irpc_name) {
  AParcel* probe = nullptr;
  if (AIBinder_prepareTransaction(binder, &probe) != STATUS_OK) return false;
  int32_t header = AParcel_getDataSize(probe);  // args begin past the interface header (cf. Redirect)
  AParcel_delete(probe);

  int32_t saved = AParcel_getDataPosition(in);
  if (AParcel_setDataPosition(in, header) != STATUS_OK) return false;
  char* name = nullptr;
  bool strongbox = false;
  if (AParcel_readString(in, &name, RkpStringAllocator) == STATUS_OK && name != nullptr) {
    strongbox = std::strcmp(IrpcInstance(name), "strongbox") == 0;
    irpc_name->assign(name);
  }
  free(name);
  AParcel_setDataPosition(in, saved);
  return strongbox;
}

// Return (creating if needed) the local device that wraps `proxy`.
AIBinder* LocalFor(AIBinder* proxy) {
  std::lock_guard<std::mutex> lk(g_mu);
  auto it = g_local_for_proxy.find(proxy);
  if (it != g_local_for_proxy.end()) return it->second;
  // teesim_router_new_device derives this proxy's real security level from the
  // wrapped HAL's getHardwareInfo(); the value passed here is only the fallback
  // used if that query fails.
  int32_t level = -1;
  AIBinder* local = teesim_router_new_device(1 /* fallback: TRUSTED_ENVIRONMENT */, proxy, &level);
  g_local_for_proxy[proxy] = local;  // may be nullptr (SOFTWARE): negative cache, do not re-probe
  if (local) {
    // Record our device so the relaxed IsKeyMintProxy never re-wraps it. We already hold g_mu; lock
    // order is g_mu -> g_our_mu. Never insert nullptr (a SOFTWARE proxy yields local==nullptr): the
    // "g_our_devices == our real devices" invariant must hold.
    std::lock_guard<std::mutex> lk(g_our_mu);
    g_our_devices.insert(local);
    if (level == 2 /* STRONGBOX */) g_strongbox_proxies.insert(proxy);
  }
  return local;
}

binder_status_t Redirect(AIBinder* local, transaction_code_t code, AParcel** in, AParcel** out,
                         binder_flags_t flags, AIBinder* proxy) {
  AParcel* my_in = nullptr;
  if (AIBinder_prepareTransaction(local, &my_in) != STATUS_OK) {
    return real_transact(proxy, code, in, out, flags);
  }
  int32_t hdr = AParcel_getDataSize(my_in);
  int32_t total = AParcel_getDataSize(*in);
  if (total < hdr || AParcel_appendFrom(*in, my_in, hdr, total - hdr) != STATUS_OK) {
    AParcel_delete(my_in);
    return real_transact(proxy, code, in, out, flags);
  }
  binder_status_t r = real_transact(local, code, &my_in, out, flags);  // consumes my_in
  AParcel_delete(*in);  // match AIBinder_transact's ownership contract
  *in = nullptr;
  return r;
}

binder_status_t HookedTransact(AIBinder* binder, transaction_code_t code, AParcel** in,
                               AParcel** out, binder_flags_t flags) {
  if (!tls_forwarding && in && *in) {
    // Deny a target app's remote-provisioning lookup so keystore2 attaches no real attest key. The
    // RKP resolution runs on this same binder thread (a current-thread tokio runtime block_on), while
    // keystore2 is still serving the app's generateKey, so getCallingUid is the app's uid. The gate is
    // per security level: keystore2 reads .tee.rkp_only for a TE request and .strongbox.rkp_only for a
    // StrongBox one, and denying an rkp-only level fails the key instead of falling back — so pick the
    // property matching this getRegistration's target (its irpcName) rather than the TEE one alone.
    if (IsRkpProvisioning(binder)) {
      int32_t uid = static_cast<int32_t>(AIBinder_getCallingUid());
      // The gate runs on the app's binder thread but outside any hooked entry point, so it stamps
      // its own context; the rid it records ties the verdict back to the line that made it.
      char rkp_ctx[64];
      tls_rkp_rid = teesim_log_new_rid();
      snprintf(rkp_ctx, sizeof(rkp_ctx), "[%d r%04x] ", uid, tls_rkp_rid);
      LogContext lc_(rkp_ctx);
      tls_rkp_uid = uid;
      tls_rkp_at_ms = NowMonoMs();
      if (!teesim_is_target_uid(uid)) {
        // Not a target *at this instant*: either the app really is out of scope, or the scope is
        // stale (a reinstall gave it a new uid and no re-resolve has run yet), or the lookup did not
        // arrive on the app's binder thread and this uid is not the app's at all. All three end the
        // same way — keystore2 gets a real, remotely provisioned attest key, and a leaf signed under
        // it keeps the REAL root of trust because we do not hold that key's private half. Say so
        // here; a silent allow is indistinguishable from never having been asked.
        tls_rkp_verdict = "allowed-not-target";
        LOGD("HookedTransact: RKP allowing IRemoteProvisioning transact code=%u for uid=%d (not a "
             "target uid at this moment; keystore2 may inject a real attest key we cannot re-root)",
             code, uid);
      } else {
        std::string irpc_name;
        bool strongbox = GetRegIsStrongBox(binder, *in, &irpc_name);
        const char* prop = strongbox ? "remote_provisioning.strongbox.rkp_only"
                                      : "remote_provisioning.tee.rkp_only";
        const char* level = strongbox ? "StrongBox" : "TEE";
        const char* irpc = irpc_name.empty() ? "<unreadable>" : irpc_name.c_str();
        char raw[PROP_VALUE_MAX] = {0};
        bool rkp_only = ReadRkpOnly(prop, raw);
        const char* val = raw[0] ? raw : "<unset>";
        if (rkp_only) {
          // The prop reads rkp_only=true. If the user deleted it, this is a reassertion (a vendor
          // .prop or a delayed config sync, #262) the daemon must undo — note it so the next
          // getUsage poll re-deletes it. We still ALLOW this one lookup: denying an rkp-only level
          // fails key generation outright (there is no batch fallback yet), which is worse than the
          // one leaked check this races with. Once the daemon re-deletes, the prop reads unset and
          // the ordinary deny -> keybox path takes over on the next provisioning.
          if (teesim_rkp_is_delete_intent(prop)) {
            teesim_rkp_note_reassert(prop);
            tls_rkp_verdict = "allowed-reasserted-pending-redelete";
            LOGW("HookedTransact: RKP lazy re-delete — %s reasserted to %s=%s for target uid=%d "
                 "despite a delete intent; allowing this lookup and asking the daemon to re-delete "
                 "(this check may leak once; the next one won't)",
                 level, prop, val, uid);
          } else {
            tls_rkp_verdict = "allowed-rkp-only-level";
            LOGI("HookedTransact: RKP NOT denying %s getRegistration for target uid=%d (irpcName=%s, "
                 "%s=%s; denial would fail key generation on an rkp-only level)",
                 level, uid, irpc, prop, val);
          }
        } else {
          tls_rkp_verdict = "denied";
          // The gate only knows what keystore2 will now do, not how the key will be rooted: a
          // patch-mode profile keeps real hardware with only its leaf re-signed.
          // DEBUG: the generateKey line that follows reports this verdict as rkp_gate=denied(...).
          LOGD("HookedTransact: RKP denying %s IRemoteProvisioning transact code=%u for target uid=%d "
               "(irpcName=%s, %s=%s; keystore2 will append no real attest-key chain)",
               level, code, uid, irpc, prop, val);
          AParcel_delete(*in);  // honour AIBinder_transact's ownership of the input parcel
          *in = nullptr;
          return STATUS_FAILED_TRANSACTION;  // -> Rust `?` -> get_attest_key_info Ok(None) on hybrid
        }
      }
    }
    // A forced-broken StrongBox, reached through a security-level binder the app obtained before
    // the switch: keystore2 still holds its StrongBox KeyMint, so the call would otherwise go
    // through. A StrongBox that goes away under a running keystore2 leaves that proxy dead, and
    // every call on it fails with DEAD_OBJECT, which keystore2 reports as its own SYSTEM_ERROR
    // ("Binder exception code TRANSACTION_FAILED"). Answer the same way, for the target alone.
    // A proxy is known as StrongBox once LocalFor has wrapped it, which the first handled call
    // does; until then only a non-handled call can pass, and keystore2 makes none for an app.
    if (IsKeyMintProxy(binder)) {
      AIBinder* local = IsHandled(code) ? LocalFor(binder) : nullptr;
      if (IsStrongBoxProxy(binder) &&
          teesim_strongbox_hidden_for(static_cast<int32_t>(AIBinder_getCallingUid()))) {
        LOGI("HookedTransact: StrongBox is forced broken; KeyMint transact code=%u from target "
             "uid=%d answered as by a dead StrongBox",
             code, static_cast<int32_t>(AIBinder_getCallingUid()));
        AParcel_delete(*in);  // honour AIBinder_transact's ownership of the input parcel
        *in = nullptr;
        return STATUS_DEAD_OBJECT;
      }
      if (local) return Redirect(local, code, in, out, flags, binder);
      // local == nullptr: a SOFTWARE-level proxy we deliberately do not wrap; fall through to
      // real_transact so keystore2's own software-key path runs untouched.
    }
  }
  return real_transact(binder, code, in, out, flags);
}

// ---- keystore2's own service: a StrongBox it cannot find -------------------------------------
//
// A device whose StrongBox is absent, or present but failing to come up, has no StrongBox instance
// in keystore2 at all: IKeystoreService.getSecurityLevel(STRONGBOX) fails right there, before any
// KeyMint is reached, with HARDWARE_TYPE_UNAVAILABLE and keystore2's own "No such security level."
// The app sees StrongBoxUnavailableException on every StrongBox request — plain keys, symmetric
// keys and imports included, not only attested ones.
//
// Everything above hooks keystore2's OUTGOING calls, which a StrongBox request only reaches after
// getSecurityLevel has already succeeded. So for a forced-broken StrongBox we also take the one
// INCOMING call that decides it: the onTransact of keystore2's IKeystoreService class. For a target
// app asking for STRONGBOX we hand keystore2 the same request for a level it never serves, and
// keystore2 answers with its genuine error — the message, the source line it names (which differs
// between releases: service.rs:133 on 16, :134 on 17) and its own log line are all its own. Nothing
// is forged, so nothing has to track keystore2's source.
//
// A key the app minted at StrongBox before the switch goes the way it goes on hardware whose
// StrongBox has died: see the km_uuid gate below.

constexpr const char* kKeystoreService = "android.system.keystore2.IKeystoreService/default";
constexpr const char* kKeystoreDescriptor = "android.system.keystore2.IKeystoreService";
constexpr transaction_code_t kGetSecurityLevel = FIRST_CALL_TRANSACTION + 0;
constexpr int32_t kLevelStrongBox = 2;
// SecurityLevel::KEYSTORE: a value of the enum that keystore2 never serves, so asking for it takes
// exactly the path a device without StrongBox takes for STRONGBOX.
constexpr int32_t kLevelNeverServed = 100;

using OnTransactFn = binder_status_t (*)(AIBinder*, transaction_code_t, const AParcel*, AParcel*);
OnTransactFn g_ks_on_transact = nullptr;

// ---- keys minted at StrongBox before it went away ----
//
// keystore2 records, per key, the KeyMint instance that holds it (keyentry.km_uuid — the security
// level as a big-endian 16-byte value, so ...02 for StrongBox) and resolves that instance whenever
// it hands a key out. On a device whose StrongBox has gone, getKeyEntry for a key minted there
// fails in that lookup with keystore2's own "No such security level device." So while keystore2
// serves an IKeystoreService call for a target app, a StrongBox km_uuid it reads from its database
// reads as one no instance carries, and keystore2 fails the lookup itself — with its own error,
// source lines and log line. Nothing else changes: the row is not written, and the same key read on
// any other call, or by any other app, still says StrongBox.
//
// A key read through the TEE's security-level binder instead (createOperation) is not touched:
// keystore2 hands it to the TEE KeyMint whatever its km_uuid says, and the TEE rejects a StrongBox
// blob with INVALID_KEY_BLOB on hardware and in our router alike.
thread_local bool tls_hide_strongbox_uuid = false;

const void* (*real_column_blob)(void*, int) = nullptr;
int (*real_column_bytes)(void*, int) = nullptr;
const char* (*real_column_name)(void*, int) = nullptr;

constexpr uint8_t kStrongBoxUuid[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
// A KeyMint uuid no security level maps to.
constexpr uint8_t kUnservedUuid[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff};

const void* HookedColumnBlob(void* stmt, int col) {
  const void* blob = real_column_blob(stmt, col);
  if (!tls_hide_strongbox_uuid || !blob || !real_column_bytes || !real_column_name) return blob;
  if (real_column_bytes(stmt, col) != 16 || std::memcmp(blob, kStrongBoxUuid, 16) != 0) return blob;
  const char* name = real_column_name(stmt, col);
  if (!name || std::strcmp(name, "km_uuid") != 0) return blob;
  LOGD("HookedColumnBlob: StrongBox km_uuid read as unserved for a target app");
  return kUnservedUuid;
}

// Sets the gate for the duration of one incoming call on this binder thread.
struct HideStrongBoxUuid {
  bool prev;
  explicit HideStrongBoxUuid(bool on) : prev(tls_hide_strongbox_uuid) {
    tls_hide_strongbox_uuid = on;
  }
  ~HideStrongBoxUuid() { tls_hide_strongbox_uuid = prev; }
};

binder_status_t KeystoreOnTransact(AIBinder* binder, transaction_code_t code, const AParcel* in,
                                   AParcel* out) {
  // Every IKeystoreService call a target makes while StrongBox is forced broken reads StrongBox
  // keys as keystore2 would with no StrongBox instance (see HideStrongBoxUuid above).
  HideStrongBoxUuid gate(
      real_column_blob && teesim_strongbox_hidden_for(static_cast<int32_t>(AIBinder_getCallingUid())));
  if (code == kGetSecurityLevel && in) {
    const int32_t pos = AParcel_getDataPosition(in);
    int32_t level = -1;
    const bool read = AParcel_readInt32(in, &level) == STATUS_OK;
    AParcel_setDataPosition(in, pos);
    if (read && level == kLevelStrongBox) {
      const int32_t uid = static_cast<int32_t>(AIBinder_getCallingUid());
      if (tls_hide_strongbox_uuid || teesim_strongbox_hidden_for(uid)) {
        static auto create = reinterpret_cast<AParcel* (*)()>(dlsym(RTLD_DEFAULT, "AParcel_create"));
        AParcel* alt = create ? create() : nullptr;
        if (alt && AParcel_writeInt32(alt, kLevelNeverServed) == STATUS_OK &&
            AParcel_setDataPosition(alt, 0) == STATUS_OK) {
          LOGI("KeystoreOnTransact: StrongBox is forced broken; getSecurityLevel(STRONGBOX) from "
               "target uid=%d answered as on a device without one",
               uid);
          binder_status_t r = g_ks_on_transact(binder, code, alt, out);
          AParcel_delete(alt);
          return r;
        }
        if (alt) AParcel_delete(alt);
        LOGW("KeystoreOnTransact: could not build the substitute request for uid=%d; StrongBox "
             "served as usual",
             uid);
      }
    }
  }
  return g_ks_on_transact(binder, code, in, out);
}

// Whether `p` points into executable code of some mapped module, and which one.
const lsplt::MapInfo* ExecMapOf(const std::vector<lsplt::MapInfo>& maps, uintptr_t p) {
  for (const auto& m : maps) {
    if ((m.perms & PROT_EXEC) && !m.path.empty() && p >= m.start && p < m.end) return &m;
  }
  return nullptr;
}

// Swap the onTransact of keystore2's IKeystoreService class for KeystoreOnTransact.
//
// AIBinder_Class is private to libbinder_ndk and its layout has moved between releases (a
// writeHeader flag was added ahead of the callbacks), so the slot is found rather than assumed: the
// class holds onCreate, onDestroy and onTransact as three consecutive function pointers into the
// module that defined the class, and nothing before them is a code pointer. onTransact is the
// third. The class object is heap-allocated by AIBinder_Class_define, so the slot is writable, and
// an aligned pointer store is atomic for the binder threads reading it.
bool PatchKeystoreService() {
  auto check = reinterpret_cast<AIBinder* (*)(const char*)>(
      dlsym(RTLD_DEFAULT, "AServiceManager_checkService"));
  if (!check) {
    LOGW("PatchKeystoreService: AServiceManager_checkService unavailable");
    return false;
  }
  AIBinder* svc = check(kKeystoreService);
  if (!svc) return false;  // not registered yet; the caller retries
  bool ok = false;
  do {
    if (AIBinder_isRemote(svc)) {
      LOGW("PatchKeystoreService: %s resolved to a remote binder; not in keystore2?",
           kKeystoreService);
      break;
    }
    const AIBinder_Class* clazz = AIBinder_getClass(svc);
    const char* desc = clazz ? AIBinder_Class_getDescriptor(clazz) : nullptr;
    if (!desc || std::strcmp(desc, kKeystoreDescriptor) != 0) {
      LOGW("PatchKeystoreService: unexpected class descriptor '%s'", desc ? desc : "(null)");
      break;
    }
    const auto maps = lsplt::MapInfo::Scan();
    auto* words = reinterpret_cast<uintptr_t*>(const_cast<AIBinder_Class*>(clazz));
    constexpr int kScan = 8;
    for (int i = 0; i + 2 < kScan; ++i) {
      const lsplt::MapInfo* a = ExecMapOf(maps, words[i]);
      const lsplt::MapInfo* b = a ? ExecMapOf(maps, words[i + 1]) : nullptr;
      const lsplt::MapInfo* c = b ? ExecMapOf(maps, words[i + 2]) : nullptr;
      if (!a || !b || !c) continue;
      if (a->inode != c->inode || b->inode != c->inode) break;
      if (words[i + 2] == reinterpret_cast<uintptr_t>(KeystoreOnTransact)) {
        ok = true;  // already ours
        break;
      }
      g_ks_on_transact = reinterpret_cast<OnTransactFn>(words[i + 2]);
      __atomic_store_n(&words[i + 2], reinterpret_cast<uintptr_t>(KeystoreOnTransact),
                       __ATOMIC_RELEASE);
      LOGI("PatchKeystoreService: IKeystoreService onTransact (slot %d, %s+0x%zx) now routed "
           "through the StrongBox gate",
           i + 2, c->path.c_str(),
           static_cast<size_t>(reinterpret_cast<uintptr_t>(g_ks_on_transact) - c->start +
                               c->offset));
      ok = true;
      break;
    }
    if (!ok) LOGW("PatchKeystoreService: no onCreate/onDestroy/onTransact run found in the class");
  } while (false);
  AIBinder_decStrong(svc);
  return ok;
}

}  // namespace

extern "C" void teesim_hook_set_forwarding(bool forwarding) { tls_forwarding = forwarding; }

// The RKP gate's verdict for this thread, for the router to print on its generateKey line. Reading
// it clears it, so a later request that never reaches the gate reports "none" rather than inheriting
// the previous request's answer from the same binder thread. The age is what catches the case
// clearing cannot: a verdict armed for a request keystore2 then abandoned stays latched on the
// thread until something reads it, and only its age says it is not this request's.
extern "C" void teesim_hook_take_rkp_verdict(TsRkpVerdict* out) {
  if (!out) return;
  out->verdict = tls_rkp_verdict;
  out->uid = tls_rkp_uid;
  out->rid = tls_rkp_rid;
  out->age_ms = tls_rkp_at_ms != 0 ? static_cast<uint32_t>(NowMonoMs() - tls_rkp_at_ms) : 0;
  tls_rkp_verdict = "none";
  tls_rkp_uid = -1;
  tls_rkp_rid = 0;
  tls_rkp_at_ms = 0;
}

// Only hook real ELF modules: the main executable and shared libraries. Feeding
// LSPlt a non-ELF mapping (fonts, dex, oat, apk) makes its ELF parser fault.
bool IsHookableElf(const std::string& path, const std::string& exe) {
  if (path == exe) return true;
  if (path.size() < 3) return false;
  return path.compare(path.size() - 3, 3, ".so") == 0;
}

extern "C" bool teesim_hook_install() {
  // Resolved, not hooked: the uuid gate only reads a column's size and name. keystore2 already has
  // libsqlite loaded; ask for that copy rather than load one.
  {
    void* sq = dlopen("libsqlite.so", RTLD_NOW | RTLD_NOLOAD);
    void* where = sq ? sq : RTLD_DEFAULT;
    real_column_bytes = reinterpret_cast<int (*)(void*, int)>(dlsym(where, "sqlite3_column_bytes"));
    real_column_name =
        reinterpret_cast<const char* (*)(void*, int)>(dlsym(where, "sqlite3_column_name"));
    if (!real_column_bytes || !real_column_name)
      LOGW("teesim_hook_install: libsqlite column accessors not found; StrongBox keys minted "
           "before a forced break stay reachable");
  }
  // The service gate makes a binder call (servicemanager), which must not run on the thread the
  // injector borrowed: that thread may be stopped inside a transaction of its own. A thread of our
  // own does it, retrying while keystore2 is still registering its service.
  std::thread([] {
    for (int i = 0; i < 60; ++i) {
      if (PatchKeystoreService()) return;
      sleep(1);
    }
    LOGW("teesim_hook_install: IKeystoreService not patched; a forced-broken StrongBox is refused "
         "only at KeyMint");
  }).detach();
  LogRkpPolicySnapshot();  // one-shot ground truth for the RKP-denial decisions HookedTransact makes
  char exe_buf[512] = {0};
  ssize_t n = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
  std::string exe = n > 0 ? std::string(exe_buf, n) : std::string();

  const auto maps = lsplt::MapInfo::Scan();

  // Register the AIBinder_transact hook across a chosen set of modules and commit. `exe_only`
  // limits it to the main executable; otherwise every ELF module (main exe + .so) is probed.
  auto register_and_commit = [&](bool exe_only) {
    std::set<std::pair<dev_t, ino_t>> seen;
    for (const auto& m : maps) {
      if (m.path.empty() || m.inode == 0) continue;
      if (exe_only ? (m.path != exe) : !IsHookableElf(m.path, exe)) continue;
      if (!seen.insert({m.dev, m.inode}).second) continue;
      lsplt::RegisterHook(m.dev, m.inode, "AIBinder_transact",
                          reinterpret_cast<void*>(HookedTransact),
                          reinterpret_cast<void**>(&real_transact));
      // keystore2 reads its key database through libsqlite; see HookedColumnBlob.
      if (!real_column_blob) {
        lsplt::RegisterHook(m.dev, m.inode, "sqlite3_column_blob",
                            reinterpret_cast<void*>(HookedColumnBlob),
                            reinterpret_cast<void**>(&real_column_blob));
      }
    }
    // CommitHook returns false when a probed module doesn't import the symbol, which is
    // expected; success is that the caller's slot was patched (backup set).
    lsplt::CommitHook();
  };

  // The transaction we intercept — keystore2 forwarding to the real KeyMint — is issued from
  // the main executable, which is where AIBinder_transact is imported (keystore2's binder client
  // is linked into the binary). So probe just the executable's PLT first: this avoids scanning
  // (and having LSPlt warn about) every unrelated .so. Only if the importer isn't the executable
  // on some build do we widen to a full ELF scan, so coverage is never lost.
  if (!exe.empty()) {
    register_and_commit(/*exe_only=*/true);
    if (real_transact != nullptr) {
      LOGI("teesim_hook_install: AIBinder_transact patched in the main executable (%s); "
           "sqlite3_column_blob %s",
           exe.c_str(), real_column_blob ? "patched" : "not imported");
      return true;
    }
  }
  register_and_commit(/*exe_only=*/false);
  LOGI("teesim_hook_install: AIBinder_transact %s after full ELF scan",
       real_transact != nullptr ? "patched" : "not found (no importer)");
  return real_transact != nullptr;
}
