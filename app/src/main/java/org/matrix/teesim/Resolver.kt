package org.matrix.teesim

import java.io.File
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONArray
import org.json.JSONObject

/**
 * Turns a validated [ConfigStore.Config] plus the frozen [Harvester.Record], system properties and
 * the clock into the full-replace `config` message the interceptor library parses in
 * common/control.cpp ApplyConfig().
 *
 * Field names mirror control.cpp exactly: top level: type, epoch, bootInfo, profiles bootInfo:
 * verifiedBootKey(b64), verifiedBootHash(b64), moduleHash(b64, optional), deviceLocked,
 * verifiedBootState, strongBoxAvailable, attestVersionTee, attestVersionStrongBox,
 * strongBoxForceBroken profile: id, keyboxB64, keyboxStrongBoxB64 (optional), mode,
 * securityLevel(int), osVersion, osPatchLevel, vendorPatchLevel, bootPatchLevel, deviceIds{...}, verifiedBootHash(b64, only when it differs from bootInfo's), packages[], uids[].
 * packages[] is every explicit package-name entry verbatim (kept even when not installed, since a
 * name-match still fires on a later install); uids[] is the independent effective caller-uid set
 * (resolved packages + raw uid:N tokens + autoIncludeNewApps expansion, never -1). The router
 * matches package name first, uid second, so the two arrays need not be the same length. See
 * [Scope].
 */
object Resolver {

    private val b64 = Base64.getEncoder()
    private val epochSeq = AtomicLong(System.currentTimeMillis())

    /** Build the next config push, or throw if a keybox can't be read. */
    fun resolve(config: ConfigStore.Config, harvest: Harvester.Record): JSONObject {
        val msg = JSONObject()
        msg.put("type", "config")
        msg.put("epoch", epochSeq.incrementAndGet())
        msg.put("redactSalt", Redact.saltBase64())

        msg.put(
            "bootInfo",
            JSONObject().apply {
                // Effective boot key/hash: the override when active (an unlocked device's all-zero
                // capture replaced by ro.boot.vbmeta.*, a stable fallback, or the user's edit),
                // else the real capture. Never all-zero, so the attested key still verifies.
                put("verifiedBootKey", b64.encodeToString(harvest.effectiveBootKey()))
                put("verifiedBootHash", b64.encodeToString(harvest.effectiveBootHash()))
                // The MODULE_HASH to attach to generation-mode keys, so they carry the tag
                // keystore2 sends the real HAL only once per boot (and never resends to a TA built
                // afterwards). Re-derived live at each commit from keystore2's own
                // getSupplementaryAttestationInfo blob (SHA-256'd) — the exact digest keystore2
                // pushed to the real HAL — so it stays correct even after an APEX/Play-system
                // update changes the module set; the persisted capture/override is only a fallback
                // when that live source is unavailable. Emitted only for KeyMint v4+ attestations
                // (the TA gates on version), so an older profile never carries it.
                val moduleHash =
                    Harvester.resolveModuleHash().takeIf { hash -> hash.any { it.toInt() != 0 } }
                        ?: harvest.effectiveModuleHash()
                moduleHash?.let { put("moduleHash", b64.encodeToString(it)) }
                // Always present a locked, Verified boot state. Module users run unlocked
                // bootloaders, and reporting the device's real state (unlocked / Unverified) fails
                // attestation by construction. These are the "required" overrides the WebUI shows
                // read-only.
                put("deviceLocked", true)
                put("verifiedBootState", 0)
                // Whether the device's StrongBox can really produce a hardware-backed attested key
                // (probed at harvest). It gates patch mode at the StrongBox level: when false, keys
                // requested at StrongBox fall back to generation even in a patch profile.
                put("strongBoxAvailable", harvest.strongBoxAvailable)
                // The attestationVersion each level reports: the harvested value on a device that
                // attested in hardware, a synthesized OS-appropriate one with no working hardware,
                // or the user's override — all captured by effectiveInt over the synthesized
                // default. StrongBox has its own rule; see presentedStrongBoxVersion.
                val effVersion =
                    harvest.effectiveInt(
                        "attestationVersion",
                        Harvester.effectiveAttestation(harvest).second,
                    )
                put("attestVersionTee", effVersion)
                put(
                    "attestVersionStrongBox",
                    Harvester.presentedStrongBoxVersion(harvest, effVersion),
                )
                // Force a broken StrongBox device-wide: keystore2 reports no StrongBox to target
                // apps, so no app reaches a level we have no keybox for.
                put("strongBoxForceBroken", config.strongBox.forceBroken)
            },
        )

        // Resolve each profile ONCE, here, and keep the ProfileScope: this is the only place in the
        // daemon that calls Scope.resolve, so it is also the only place that pays for the
        // installed-app enumeration an auto-including profile needs. Everything else (ReAttest,
        // /keys/db, /scope, the WebUI) reads the snapshot published below rather than resolving
        // again.
        val profiles = JSONArray()
        val scopes = ArrayList<Scope.ProfileScope>(config.profiles.size)
        for (p in config.profiles) {
            val scope = Scope.resolve(p, config.profiles.filter { it.id != p.id })
            scopes.add(scope)
            profiles.put(resolveProfile(p, scope, harvest))
        }
        msg.put("profiles", profiles)

        // The rkp_only props the user deleted, so the hook can tell a genuine rkp_only=true from
        // one a vendor .prop reasserted after a delete, and ask the daemon (via the getUsage
        // reply) to re-delete it. Device-wide, full replace each push; empty when nothing is
        // deleted.
        val rkpDeleted = JSONArray()
        for (name in RkpStore.load().keys) rkpDeleted.put(name)
        msg.put("rkpDeleted", rkpDeleted)

        // Published as the last act of building the message, so a resolve that throws part-way
        // publishes nothing. There is no "push succeeded" moment to wait for instead: Control.push
        // only stages the JSON for the connection thread, and actual delivery is confirmed much
        // later by the lib's ack. So the snapshot means "the config the daemon last resolved and
        // staged", which is exactly what the WebUI and ReAttest need to reason about.
        Scope.publishResolved(msg.getLong("epoch"), scopes)
        return msg
    }

    /**
     * The OS version and patch levels a profile presents, in the integer encoding the attestation
     * carries them in. Null for a value that does not resolve, which is how a profile declines to
     * report one: an empty field reuses what was harvested, `system_property` reads the build
     * property, `no` reports 0, and anything else is the mini-language date.
     *
     * Shared so the push and the system properties it is reflected into ([App.applySystemProps])
     * cannot drift apart — the property is only ever a second face of the value being attested.
     */
    data class Levels(
        val osVersion: Int?,
        val osPatchLevel: Int?,
        val vendorPatchLevel: Int?,
        val bootPatchLevel: Int?,
    )

    fun levels(p: ConfigStore.ProfileConfig, harvest: Harvester.Record): Levels =
        Levels(
            osVersion =
                when {
                    p.osVersion.isBlank() || p.osVersion.equals("harvested", true) ->
                        harvest.osVersion
                    p.osVersion.equals("system_property", true) -> DeviceProps.propOsVersion()
                    else -> DeviceProps.parseOsVersion(p.osVersion)
                },
            osPatchLevel = DeviceProps.resolvePatch(p.patchSystem, "system", harvest.osPatchLevel),
            vendorPatchLevel =
                DeviceProps.resolvePatch(p.patchVendor, "vendor", harvest.vendorPatchLevel),
            bootPatchLevel = DeviceProps.resolvePatch(p.patchBoot, "boot", harvest.bootPatchLevel),
        )

    private fun resolveProfile(
        p: ConfigStore.ProfileConfig,
        scope: Scope.ProfileScope,
        harvest: Harvester.Record,
    ): JSONObject {
        val o = JSONObject()
        o.put("id", p.id)

        val keyboxBytes = File(Const.DATA_DIR, p.keybox).readBytes()
        o.put("keyboxB64", b64.encodeToString(keyboxBytes))

        // The profile's StrongBox keybox, when it names one: the router builds that level's TA from
        // it, so the two levels present different batch certificates the way two separately
        // provisioned secure elements do. Without one the StrongBox level shares the keybox above —
        // a signer a verifier can read off a single StrongBox leaf, whose issuer would name the TEE
        // while its own record says StrongBox.
        if (p.keyboxStrongBox.isNotEmpty()) {
            val sbBytes = File(Const.DATA_DIR, p.keyboxStrongBox).readBytes()
            o.put("keyboxStrongBoxB64", b64.encodeToString(sbBytes))
        }

        // Operation mode: "patch" re-signs the real hardware attestation, "generation" mints the
        // whole key in our TA. The router still forces generation for a level whose hardware is
        // unavailable.
        o.put("mode", p.mode)

        // Security level is not a profile choice: it is the device's real harvested level, except
        // that a device with no working hardware attestation (software-only / TEE-broken) presents
        // a fabricated TrustedEnvironment so a spoofed key still claims hardware (see
        // effectiveAttestation).
        o.put(
            "securityLevel",
            harvest.effectiveInt(
                "attestationSecurityLevel",
                Harvester.effectiveAttestation(harvest).first,
            ),
        )

        // OS version and the three patch levels, resolved from the config mini-language. Each is
        // omitted (=> not reported) when it does not resolve.
        val levels = levels(p, harvest)
        levels.osVersion?.let { o.put("osVersion", it) }
        levels.osPatchLevel?.let { o.put("osPatchLevel", it) }
        levels.vendorPatchLevel?.let { o.put("vendorPatchLevel", it) }
        levels.bootPatchLevel?.let { o.put("bootPatchLevel", it) }

        // Device IDs and the verified boot hash: an explicit profile value wins; everything it
        // leaves empty takes the default [ProfileDefaults] resolves — what this profile's own
        // keybox states about the device it was provisioned for, else the harvest baseline (the
        // real captured id, else the value read from the OS at harvest). An id with neither is
        // omitted, which declines it.
        val defaults = ProfileDefaults.of(p.keybox, harvest)
        val ids = JSONObject()
        for (field in ProfileDefaults.FIELDS) {
            if (field == "verifiedBootHash") continue
            val v = ProfileDefaults.effective(p, field, defaults)
            if (v.isNotBlank()) ids.put(field, v)
        }
        if (ids.length() > 0) o.put("deviceIds", ids)

        // The root of trust this profile attests, when it is not the device-wide one in bootInfo: a
        // spoof the profile names, or the hash its keybox states. Attested only: the TA's
        // key-encryption key does not depend on it, so keys survive a change to it.
        val bootHash = ProfileDefaults.bootHash(p, harvest, defaults)
        if (!bootHash.contentEquals(harvest.effectiveBootHash())) {
            o.put("verifiedBootHash", b64.encodeToString(bootHash))
        }

        // packages[] (attestation name-match, verbatim incl. not-yet-installed) and uids[]
        // (caller-uid fallback, effective set with no -1) resolved centrally by Scope, which also
        // folds in raw uid:N tokens and the autoIncludeNewApps expansion and logs the per-entry
        // detail. The two arrays are independent here (uids[] may be longer or shorter than
        // packages[]), so each carries its own companion: packageUsers[] says which Android user a
        // name-match is confined to, and uidPackages[] names the package behind a uid for the
        // legacy keystore1 path, which has to rebuild an attestation application id the caller
        // never got to send.
        o.put("packages", JSONArray(scope.packageNames))
        val packageUsers = JSONArray()
        for (u in scope.packageUsers) packageUsers.put(u)
        o.put("packageUsers", packageUsers)
        val uids = JSONArray()
        val uidPackages = JSONArray()
        for (u in scope.uids) {
            uids.put(u)
            uidPackages.put(scope.uidPackages[u] ?: "")
        }
        o.put("uids", uids)
        o.put("uidPackages", uidPackages)
        return o
    }
}
