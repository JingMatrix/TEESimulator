// Pure, DOM-free validators driven entirely off the schema. Every error is hard
// (it blocks Save); there is no warnings tier. Exercised directly by
// tests/domain.test.mjs, which is why nothing here touches the DOM or the bridge.

import {
  FIELDS, KEYBOX_RE, APP_ENTRY_RE, PROFILE_RE, VERSION,
} from "./schema.js";
import { getPath } from "./path.js";

// Validate one profile in isolation (no cross-profile knowledge here).
// Returns an array of { field, msg }; field matches a descriptor.key, or the
// synthetic "__name" for the profile name itself.
export function validateProfile(name, profile) {
  const errors = [];

  if (!PROFILE_RE.test(name)) {
    errors.push({ field: "__name", msg: "Name must be 1-32 chars: letters, digits, - or _." });
  }
  if (!profile || typeof profile !== "object") {
    errors.push({ field: "__name", msg: "Profile is not an object." });
    return errors;
  }

  for (const f of FIELDS) {
    const value = getPath(profile, f.path);

    if (f.type === "applist" || f.type === "scope") {
      const apps = Array.isArray(value) ? value : [];
      // "At least one app" no longer holds when auto-include covers the profile: an empty
      // apps list is fine precisely when autoIncludeNewApps is on (the daemon then targets
      // every unclaimed user app, so there is nothing to hand-pick).
      const autoIncludes = profile.autoIncludeNewApps === true;
      if (f.required && apps.length < 1 && !autoIncludes) {
        errors.push({ field: f.key, msg: "At least one app is required (or turn on Auto-include new apps)." });
      }
      // Each entry is a package name, a package@user name, OR a raw uid: token (APP_ENTRY_RE),
      // not package-only.
      for (const entry of apps) {
        if (typeof entry !== "string" || !APP_ENTRY_RE.test(entry)) {
          errors.push({ field: f.key, msg: `Invalid app entry: ${entry}` });
        }
      }
      continue;
    }

    if (f.key === "keybox") {
      if (!value || !KEYBOX_RE.test(value)) {
        errors.push({ field: f.key, msg: "A keybox ending in .xml is required." });
      }
      continue;
    }

    // The StrongBox keybox exists to give the two levels DIFFERENT batch certificates, so naming
    // the profile's own keybox again would be the shared signer it replaces, only spelled out.
    if (f.key === "keyboxStrongBox" && value && value === profile.keybox) {
      errors.push({
        field: f.key,
        msg: "The StrongBox keybox must differ from the keybox above; one keybox signing both " +
          "security levels is what it exists to replace.",
      });
      continue;
    }

    // A toggle carries a boolean, not a string, so it is never format-checked (its regex-less
    // descriptor already skips the scalar branch below, but guard explicitly so a future
    // required/re on a non-string type can't misfire against the empty-string check).
    if (f.type === "toggle") continue;

    // Generic scalar. Format is checked only when a value is present, so an
    // optional field left blank is fine; presence is a separate, explicit flag.
    if (f.re && value !== undefined && value !== "" && !f.re.test(value)) {
      errors.push({ field: f.key, msg: `Invalid ${f.label.toLowerCase()}: ${value}` });
    }
    if (f.required && (value === undefined || value === "")) {
      errors.push({ field: f.key, msg: `${f.label} is required.` });
    }
  }

  // Mirrors ConfigStore: all zeros is what a device with no verified boot reports, and the daemon
  // refuses the whole config over it, so say so here rather than let Save fail.
  const hash = profile.verifiedBootHash;
  if (typeof hash === "string" && /^0{64}$/.test(hash)) {
    errors.push({ field: "verifiedBootHash", msg: "All zeros is what a device with no verified boot reports; attestation is refused for it." });
  }

  return errors;
}

// Validate the whole config, including the one rule no single profile can see:
// a package may appear in at most one profile (routing is package -> one profile).
// Returns { ok, errors: [{ profile, field, msg }] }.
export function validateConfig(config) {
  const errors = [];

  if (!config || typeof config !== "object" || Array.isArray(config)) {
    return { ok: false, errors: [{ profile: null, field: null, msg: "Config must be an object." }] };
  }
  if (config.version !== VERSION) {
    errors.push({ profile: null, field: null, msg: `Unsupported version (expected ${VERSION}).` });
  }
  const profiles = config.profiles;
  if (!profiles || typeof profiles !== "object" || Array.isArray(profiles)) {
    errors.push({ profile: null, field: null, msg: "Config.profiles must be an object." });
    return { ok: errors.length === 0, errors };
  }

  // Per-profile checks.
  for (const name of Object.keys(profiles)) {
    for (const e of validateProfile(name, profiles[name])) {
      errors.push({ profile: name, field: e.field, msg: e.msg });
    }
  }

  // The device-wide StrongBox policy. An absent object is the default, not an error, so a config
  // written before the setting existed stays valid.
  const sbRaw = config.strongBox;
  if (sbRaw !== undefined && (typeof sbRaw !== "object" || sbRaw === null || Array.isArray(sbRaw))) {
    errors.push({ profile: null, field: "strongBox", msg: "config.strongBox must be an object." });
  }

  // Cross-profile: which profiles claim each package? Dedup within a profile
  // first (new Set) so a package listed twice in ONE profile is a single claim,
  // not a false cross-profile duplicate.
  const owners = new Map(); // pkg -> [profileName, ...] (distinct profiles)
  for (const name of Object.keys(profiles)) {
    const apps = Array.isArray(profiles[name] && profiles[name].apps) ? profiles[name].apps : [];
    for (const pkg of new Set(apps)) {
      if (!owners.has(pkg)) owners.set(pkg, []);
      owners.get(pkg).push(name);
    }
  }
  for (const [pkg, claimants] of owners) {
    if (claimants.length > 1) {
      for (const name of claimants) {
        errors.push({
          profile: name, field: "apps",
          msg: `App entry ${pkg} is claimed by ${claimants.length} profiles; it must be unique.`,
        });
      }
    }
  }

  // A few toggles are whole-device claims: auto-include targets "every unclaimed user app", and
  // applying properties writes the one set of system properties this device has. Two profiles
  // claiming either would fight over it, so the daemon honours at most one. Flag every offender,
  // so the user sees exactly which profiles to reconcile.
  for (const f of FIELDS) {
    if (!f.exclusive) continue;
    const claimants = Object.keys(profiles).filter(
      (name) => profiles[name] && getPath(profiles[name], f.path) === true);
    if (claimants.length < 2) continue;
    for (const name of claimants) {
      errors.push({
        profile: name, field: f.key,
        msg: `Only one profile may ${f.exclusive}; ${claimants.length} do.`,
      });
    }
  }

  return { ok: errors.length === 0, errors };
}
