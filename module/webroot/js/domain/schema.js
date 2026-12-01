// The single source of truth for a config profile's shape.
//
// The form, the validator, and the on-disk persistence all read from FIELDS.
// Adding a profile field is one new descriptor in the array below — it then
// renders, validates, and saves automatically. A brand-new *widget type* also
// needs one case in ui/field.js; an existing type needs nothing else.
//
// Pure data only: no DOM, no I/O. Its one import (domain/path.js) is itself pure,
// which is what keeps the domain layer unit-testable device-free.

import { setPath } from "./path.js";

export const VERSION = 1;

// Whitelists. A value has to match its regex before it may be saved, and the
// same regexes double as the shell-injection backstop (defence in depth — even
// unmatched input stays quoted by bridge/shell.js).
export const PKG_RE = /^[A-Za-z0-9_.]+$/;
// A package name optionally suffixed with the Android user it lives in: "com.foo" is the app as
// installed for the primary user, "com.foo@10" the same app inside user 10 — a work profile or a
// secondary user, whose copy runs under its own uid and is a separate caller to keystore.
export const PKG_USER_RE = /^[A-Za-z0-9_.]+@\d+$/;
// A raw-uid targeting token (advanced): "uid:" followed by one or more digits, e.g.
// "uid:10123". It lets a profile target a caller uid directly — a shared-uid app, or an
// app whose package name is unknown — bypassing package-name resolution. An apps[] entry
// is valid when it is a package name, a package@user name, OR a uid token; APP_ENTRY_RE is that
// union and is the per-item check the schema/validator use in place of the package-only PKG_RE.
export const UID_RE = /^uid:\d+$/;
export const APP_ENTRY_RE = /^([A-Za-z0-9_.]+(@\d+)?|uid:\d+)$/;

// The package half and the user half of an apps[] entry. A bare package name is user 0, which is
// what it has always meant; anything unparseable comes back as user 0 with the whole string as the
// name, so a caller never has to special-case a malformed entry that validation already rejects.
export function splitEntry(entry) {
  const s = String(entry == null ? "" : entry);
  const at = s.indexOf("@");
  if (at < 0) return { pkg: s, userId: 0 };
  const digits = s.slice(at + 1);
  if (!digits || !/^\d+$/.test(digits)) return { pkg: s, userId: 0 };
  return { pkg: s.slice(0, at), userId: Number(digits) };
}

/** The apps[] entry naming `pkg` inside `userId` — the mirror of splitEntry, and of Scope.entryToken. */
export function entryToken(pkg, userId) {
  return userId ? pkg + "@" + userId : pkg;
}
export const PROFILE_RE = /^[A-Za-z0-9_-]{1,32}$/;
export const KEYBOX_RE = /^[A-Za-z0-9._-]+\.xml$/;
// harvested | system_property | today | no | YYYY-MM | YYYY-MM-DD, with month 01-12
// and day 01-31 so impossible calendar values (month 00/13, day 00/32+) are rejected.
// The literal tokens YYYY / MM / DD are also allowed in a date and resolved to today by
// the daemon, so "YYYY-MM-05" means "the 5th of the current month" -- or of the previous one
// while that day has not arrived yet, since a patch level may never be dated in the future.
// `harvested` reuses the
// value harvested from the device (captured from the real TEE, or fabricated when the harvest
// could not read one); `system_property` reads the build property.
export const PATCH_RE = /^(today|no|harvested|system_property|(\d{4}|YYYY)-(0[1-9]|1[0-2]|MM)(-(0[1-9]|[12]\d|3[01]|DD))?)$/;
// harvested | system_property | "16" | "16.0.0" | packed integer like "160000"
export const OSVER_RE = /^(harvested|system_property|\d+(\.\d+){0,2})$/;
// Per-profile operation mode.
export const MODE_RE = /^(patch|generation)$/;
// A spoofed verified boot hash: SHA-256 as 64 hex characters, the shape of the real one. Empty
// means the default -- what the profile's keybox states, else what this device harvested.
export const HASH_RE = /^[0-9a-fA-F]{64}$/;

// Field descriptors, in render order. Each one is:
//   key      unique id, also the inline-error key
//   path     where the value lives inside a profile object (supports nesting)
//   label    human label for the form (labelHidden drops the row where it would only repeat
//            the section title; the label still names the field in error messages)
//   group    which fieldset it renders under
//   type     which widget renders it (see ui/field.js)
//   picks    quick-pick tokens for a 'patch' field; `seed` is what its "custom…" box opens on
//   options  choices for a 'select' / 'segment'
//   optionLabels, optionHelp  a 'segment' choice's button text and its one-line meaning
//   default  value emptyProfile() seeds
//   re       format regex (per-item for 'applist'); a value is checked ONLY when
//            present, so re means "format-validate", never "required"
//   exclusive  for a 'toggle': the phrase for "only one profile may <exclusive>", which both
//            validates and tells the editor to grey this switch where another profile owns it
//   required whether a blank value is an error; independent of re, so a field can
//            be optional-but-format-validated or required-but-format-free
//   help     optional hint under the field
export const FIELDS = [
  // --- attestation record -------------------------------------------------
  {
    key: "keybox", path: ["keybox"], label: "Keybox", group: "attestation",
    type: "keybox", re: KEYBOX_RE, required: true, default: "keybox.xml",
    help: "An *.xml keybox under /data/adb/teesim; import and inspect them on Keyboxes.",
  },
  {
    key: "keyboxStrongBox", path: ["keyboxStrongBox"], label: "StrongBox keybox",
    group: "attestation", type: "keybox", re: KEYBOX_RE, required: false, default: "",
    allowNone: true,
    help: "A keybox provisioned for StrongBox, so that level signs with its own certificate. " +
      "Without one it shares the keybox above — a TEE signer, which is detectable.",
  },
  // Two modes, so they render as one segmented control rather than a drop-down: both are
  // visible at a glance and picking one is a single tap. `optionHelp` is what the chosen
  // segment means -- only the selected mode's line is shown, which is the half that matters.
  {
    key: "mode", path: ["mode"], label: "Operation mode", group: "attestation",
    type: "segment", options: ["patch", "generation"], required: true, default: "patch",
    re: MODE_RE,
    optionLabels: { patch: "Patch", generation: "Generation" },
    optionHelp: {
      patch: "Keeps the real hardware key and re-signs only its attestation with the keybox — " +
        "fewer detection points. A level whose hardware is unavailable falls back to generation.",
      generation: "Mints the whole key in software under the keybox. Works at every level.",
    },
  },
  // The device has one set of system properties, so at most one profile may drive them — the
  // validator enforces that, and the editor greys the switch on every other profile. It sits with
  // the keybox and the mode because it governs the whole profile, not one group of its values.
  {
    key: "applyProperties", path: ["applyProperties"], label: "Apply to system properties",
    group: "attestation", type: "toggle", required: false, default: false,
    exclusive: "write the device's system properties",
    help: "Writes the ids, patch levels and OS version this profile attests into the properties " +
      "they are read from — only ones this device has and that say what it attests, and never " +
      "past a reboot.",
  },
  // --- security patch levels (folded away in the editor to keep it concise). Empty means
  //     "use the default", i.e. the harvested value — so these are optional, not required. ---
  {
    key: "patchSystem", path: ["patchLevel", "system"], label: "System patch",
    group: "levels", type: "patch", re: PATCH_RE, required: false, default: "",
    picks: ["system_property", "today", "no"], seed: "YYYY-MM",
  },
  {
    key: "patchVendor", path: ["patchLevel", "vendor"], label: "Vendor patch",
    group: "levels", type: "patch", re: PATCH_RE, required: false, default: "YYYY-MM-05",
    picks: ["system_property", "@month05", "today", "no"], seed: "YYYY-MM-DD",
  },
  {
    key: "patchBoot", path: ["patchLevel", "boot"], label: "Boot patch",
    group: "levels", type: "patch", re: PATCH_RE, required: false, default: "YYYY-MM-05",
    picks: ["system_property", "@month05", "today", "no"], seed: "YYYY-MM-DD",
  },
  // --- device identity (all optional: blank means "don't provision this id") ---
  { key: "brand", path: ["brand"], label: "Brand", group: "identity", type: "text", required: false, default: "" },
  { key: "device", path: ["device"], label: "Device", group: "identity", type: "text", required: false, default: "" },
  { key: "product", path: ["product"], label: "Product", group: "identity", type: "text", required: false, default: "" },
  { key: "manufacturer", path: ["manufacturer"], label: "Manufacturer", group: "identity", type: "text", required: false, default: "" },
  { key: "model", path: ["model"], label: "Model", group: "identity", type: "text", required: false, default: "" },
  { key: "serial", path: ["serial"], label: "Serial", group: "identity", type: "text", required: false, default: "" },
  { key: "imei", path: ["imei"], label: "IMEI", group: "identity", type: "text", required: false, default: "" },
  { key: "meid", path: ["meid"], label: "MEID", group: "identity", type: "text", required: false, default: "" },
  { key: "imei2", path: ["imei2"], label: "IMEI2", group: "identity", type: "text", required: false, default: "" },
  // The OS version and the verified boot hash close the identity group: they are attested
  // about this device like the ids above, and the one place to state another device's is here,
  // beside the names and serials that have to agree with it.
  {
    key: "osVersion", path: ["osVersion"], label: "OS version",
    group: "identity", type: "patch", re: OSVER_RE, required: false, default: "",
    picks: ["system_property"], seed: "16.0.0",
  },
  // No help line: it sits among the identity fields, which carry none, and the cue beside it
  // already names the value it takes when left empty. What spoofing it costs a generation-mode
  // profile (its stored blobs are keyed by this hash) is in the README, not in the form.
  {
    key: "verifiedBootHash", path: ["verifiedBootHash"], label: "Verified boot hash",
    group: "identity", type: "text", re: HASH_RE, required: false, default: "",
  },
  // --- targeting ----------------------------------------------------------
  {
    // The section is called Target apps and the widget's own head counts them, so the label
    // would say "Apps" three inches under "Target apps".
    key: "apps", path: ["apps"], label: "Apps", labelHidden: true, group: "apps", type: "scope",
    re: APP_ENTRY_RE, required: true, default: [],
  },
  {
    key: "autoIncludeNewApps", path: ["autoIncludeNewApps"], label: "Auto-include new apps",
    group: "apps", type: "toggle", required: false, default: false,
    exclusive: "auto-include new apps",
    help: "Targets apps installed from now on, found on a rescan; existing apps stay untouched.",
  },
];

// --- the device-wide StrongBox policy ------------------------------------
// One decision, device-wide: present StrongBox as broken. Each security level of a device is a
// separately provisioned secure element with its own batch key, and that key's certificate names
// the level it belongs to — so a profile serving StrongBox from its TEE keybox leaves a certificate
// whose issuer names the TEE while the record inside it says StrongBox, which no hardware produces.
// A profile can answer that with a StrongBox keybox of its own (the keyboxStrongBox field above);
// forcing the level broken is the answer for every profile that cannot.
//
// Lives at config.json's top level as `{ "strongBox": { "forceBroken": false } }`; an absent object
// means the default, which is what the module did before the setting existed.
export const STRONGBOX_DEFAULT = { forceBroken: false };

/** A fresh copy of the default policy, so two configs never share one object. */
export function emptyStrongBox() {
  return { ...STRONGBOX_DEFAULT };
}

/**
 * The policy as read off a config, defaults filled in. Never returns null, so a config written
 * before the setting existed simply takes the defaults.
 */
export function strongBoxOf(config) {
  const raw = config && config.strongBox;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return emptyStrongBox();
  return { forceBroken: raw.forceBroken === true };
}

/** True while StrongBox is forced broken, which overrides every profile's StrongBox keybox. */
export function strongBoxBroken(config) {
  return strongBoxOf(config).forceBroken;
}

// Clone a default so two profiles never share the same array/object reference.
const cloneDefault = (v) => (Array.isArray(v) ? v.slice() : v && typeof v === "object" ? JSON.parse(JSON.stringify(v)) : v);

// Build a blank profile from the descriptor defaults, honouring nested paths.
export function emptyProfile() {
  const p = {};
  for (const f of FIELDS) setPath(p, f.path, cloneDefault(f.default));
  return p;
}

// Build a blank, valid-shaped config.
export function emptyConfig() {
  return { version: VERSION, strongBox: emptyStrongBox(), profiles: {} };
}
