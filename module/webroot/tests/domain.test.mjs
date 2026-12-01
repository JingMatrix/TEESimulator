// Device-free tests for the pure domain layer. Run: `node --test` from
// module/webroot (or `node --test tests/domain.test.mjs`). No jsdom, no ksu
// mock — domain/* imports neither the DOM nor the bridge, which is the whole
// point of keeping it pure.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  emptyProfile, emptyConfig,
  PKG_RE, PKG_USER_RE, PROFILE_RE, KEYBOX_RE, PATCH_RE, OSVER_RE, MODE_RE, HASH_RE, UID_RE,
  APP_ENTRY_RE,
  splitEntry, entryToken, strongBoxOf, strongBoxBroken, emptyStrongBox,
} from "../js/domain/schema.js";
import { validateConfig, validateProfile } from "../js/domain/validate.js";

// A minimal profile that should pass: defaults from emptyProfile() + one app.
function validProfile(apps = ["com.example.app"]) {
  const p = emptyProfile();
  p.apps = apps.slice();
  return p;
}
function configWith(profiles) {
  return { version: 1, profiles };
}

test("validateConfig accepts a well-formed config", () => {
  const r = validateConfig(configWith({ pixel: validProfile() }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.equal(r.errors.length, 0);
});

test("emptyConfig is valid and JSON round-trips", () => {
  const round = JSON.parse(JSON.stringify(emptyConfig()));
  const r = validateConfig(round);
  assert.equal(r.ok, true);
});

test("emptyProfile JSON round-trips to an equal object", () => {
  const a = emptyProfile();
  const b = JSON.parse(JSON.stringify(a));
  assert.deepEqual(b, a);
  // With one app added it validates cleanly.
  b.apps = ["com.x"];
  assert.equal(validateConfig(configWith({ p: b })).ok, true);
});

test("version must be 1", () => {
  const r = validateConfig({ version: 2, profiles: { p: validProfile() } });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /version/i.test(e.msg)));
});

test("a non-object config is rejected, not thrown", () => {
  assert.equal(validateConfig(null).ok, false);
  assert.equal(validateConfig([]).ok, false);
  assert.equal(validateConfig("x").ok, false);
});

test("a profile with zero apps is rejected", () => {
  const r = validateConfig(configWith({ p: validProfile([]) }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.profile === "p" && e.field === "apps"));
});

test("a profile missing its keybox is rejected", () => {
  const p = validProfile();
  p.keybox = "";
  const r = validateConfig(configWith({ p }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.profile === "p" && e.field === "keybox"));
});

test("a bad package name is rejected", () => {
  const r = validateConfig(configWith({ p: validProfile(["com.ok", "bad name!"]) }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.field === "apps"));
});

test("an out-of-grammar patch level is rejected", () => {
  const p = validProfile();
  p.patchLevel.system = "2024-1"; // one-digit month: not YYYY-MM
  const r = validateConfig(configWith({ p }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.field === "patchSystem"));
});

test("an impossible patch date is rejected", () => {
  for (const bad of ["2024-13", "2024-00", "2024-01-32", "2024-01-00"]) {
    const p = validProfile();
    p.patchLevel.system = bad;
    const r = validateConfig(configWith({ p }));
    assert.equal(r.ok, false, `expected ${bad} to be rejected`);
    assert.ok(r.errors.some((e) => e.field === "patchSystem"), `expected a patchSystem error for ${bad}`);
  }
});

test("optional identity fields may be left blank", () => {
  const p = validProfile();
  p.brand = ""; p.model = ""; p.imei = ""; // identity is optional
  const r = validateConfig(configWith({ p }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test("an invalid profile name is rejected", () => {
  assert.ok(validateProfile("has space", validProfile()).some((e) => e.field === "__name"));
  assert.ok(validateProfile("x".repeat(33), validProfile()).some((e) => e.field === "__name"));
  assert.equal(validateProfile("ok-name_1", validProfile()).some((e) => e.field === "__name"), false);
});

test("a package in two profiles is a hard error on BOTH", () => {
  const r = validateConfig(configWith({
    a: validProfile(["com.dup", "com.a"]),
    b: validProfile(["com.dup", "com.b"]),
  }));
  assert.equal(r.ok, false);
  const dupErrs = r.errors.filter((e) => e.field === "apps" && /unique/i.test(e.msg));
  assert.ok(dupErrs.some((e) => e.profile === "a"));
  assert.ok(dupErrs.some((e) => e.profile === "b"));
});

test("a package listed twice in ONE profile is not a cross-profile duplicate", () => {
  const r = validateConfig(configWith({ a: validProfile(["com.dup", "com.dup", "com.a"]) }));
  const dupErrs = r.errors.filter((e) => e.field === "apps" && /unique/i.test(e.msg));
  assert.equal(dupErrs.length, 0, JSON.stringify(dupErrs));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

// --- scope: raw-uid tokens & auto-include --------------------------------
test("a uid: token is accepted as an app entry", () => {
  const r = validateConfig(configWith({ p: validProfile(["com.ok", "uid:10123"]) }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test("a malformed uid token is rejected", () => {
  for (const bad of ["uid:", "uid:x", "uid: 10", "uid:-1", "uid:10.0"]) {
    const r = validateConfig(configWith({ p: validProfile(["com.ok", bad]) }));
    assert.equal(r.ok, false, `expected ${bad} to be rejected`);
    assert.ok(r.errors.some((e) => e.field === "apps"), `expected an apps error for ${bad}`);
  }
});

// --- scope: per-user (work profile / secondary user) entries -------------
test("a pkg@user entry is accepted as an app entry", () => {
  const r = validateConfig(configWith({ p: validProfile(["com.ok", "com.ok@10", "com.other@11"]) }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test("a malformed user suffix is rejected", () => {
  for (const bad of ["com.ok@", "com.ok@x", "com.ok@ 10", "com.ok@-1", "com.ok@1.0", "com.ok@10@11", "@10"]) {
    const r = validateConfig(configWith({ p: validProfile([bad]) }));
    assert.equal(r.ok, false, `expected ${bad} to be rejected`);
    assert.ok(r.errors.some((e) => e.field === "apps"), `expected an apps error for ${bad}`);
  }
});

test("the same package in two users may live in two profiles", () => {
  // They are two callers with two uids, so this is not the double-claim the router forbids.
  const r = validateConfig(configWith({ a: validProfile(["com.dual"]), b: validProfile(["com.dual@10"]) }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test("the same pkg@user in two profiles is still a duplicate claim", () => {
  const r = validateConfig(configWith({ a: validProfile(["com.dual@10"]), b: validProfile(["com.dual@10"]) }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.field === "apps" && /unique/i.test(e.msg)));
});

test("splitEntry / entryToken round-trip an entry", () => {
  assert.deepEqual(splitEntry("com.foo"), { pkg: "com.foo", userId: 0 });
  assert.deepEqual(splitEntry("com.foo@10"), { pkg: "com.foo", userId: 10 });
  // A malformed suffix is never split: the whole string stays the package, so a caller sees the
  // entry validation already rejects rather than a silently truncated name.
  assert.deepEqual(splitEntry("com.foo@x"), { pkg: "com.foo@x", userId: 0 });
  assert.equal(entryToken("com.foo", 0), "com.foo");
  assert.equal(entryToken("com.foo", 10), "com.foo@10");
  for (const e of ["com.foo", "com.foo@10", "com.foo@0"]) {
    const { pkg, userId } = splitEntry(e);
    assert.equal(entryToken(pkg, userId), e === "com.foo@0" ? "com.foo" : e);
  }
});

test("autoIncludeNewApps=true makes an empty apps list valid", () => {
  const p = validProfile([]);
  p.autoIncludeNewApps = true;
  const r = validateConfig(configWith({ p }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test("autoIncludeNewApps=false with an empty apps list is still invalid", () => {
  const p = validProfile([]);
  p.autoIncludeNewApps = false;
  const r = validateConfig(configWith({ p }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.profile === "p" && e.field === "apps"));
});

test("two profiles both auto-including new apps is an error on BOTH", () => {
  const a = validProfile(["com.a"]); a.autoIncludeNewApps = true;
  const b = validProfile(["com.b"]); b.autoIncludeNewApps = true;
  const r = validateConfig(configWith({ a, b }));
  assert.equal(r.ok, false);
  const autoErrs = r.errors.filter((e) => e.field === "autoIncludeNewApps");
  assert.ok(autoErrs.some((e) => e.profile === "a"));
  assert.ok(autoErrs.some((e) => e.profile === "b"));
});

test("exactly one profile auto-including new apps is fine", () => {
  const a = validProfile(["com.a"]); a.autoIncludeNewApps = true;
  const b = validProfile(["com.b"]);
  const r = validateConfig(configWith({ a, b }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test("two profiles both applying system properties is an error on BOTH", () => {
  const a = validProfile(["com.a"]); a.applyProperties = true;
  const b = validProfile(["com.b"]); b.applyProperties = true;
  const r = validateConfig(configWith({ a, b }));
  assert.equal(r.ok, false);
  const errs = r.errors.filter((e) => e.field === "applyProperties");
  assert.ok(errs.some((e) => e.profile === "a"));
  assert.ok(errs.some((e) => e.profile === "b"));
});

test("exactly one profile applying system properties is fine", () => {
  const a = validProfile(["com.a"]); a.applyProperties = true;
  const b = validProfile(["com.b"]);
  const r = validateConfig(configWith({ a, b }));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

// --- regex whitelists ----------------------------------------------------
// ---- StrongBox: a per-profile keybox plus one device-wide policy ---------

test("emptyConfig defaults to the behaviour the module always had", () => {
  const c = emptyConfig();
  assert.deepEqual(c.strongBox, { forceBroken: false });
  assert.equal(strongBoxBroken(c), false);
  assert.equal(emptyProfile().keyboxStrongBox, "");
  // Each call gets its own object, so two configs can never share one.
  assert.notEqual(emptyStrongBox(), emptyStrongBox());
});

test("a config written before the setting existed reads as the default, not an error", () => {
  const c = { version: 1, profiles: { p: validProfile() } };
  assert.deepEqual(strongBoxOf(c), { forceBroken: false });
  assert.equal(validateConfig(c).ok, true);
});

test("strongBoxOf tolerates junk in place of the policy", () => {
  for (const junk of [null, undefined, 7, "x", [], { forceBroken: "yes" }]) {
    assert.deepEqual(strongBoxOf({ strongBox: junk }), { forceBroken: false });
  }
});

test("a non-object StrongBox policy is rejected, not thrown", () => {
  const r = validateConfig({ version: 1, strongBox: [], profiles: { p: validProfile() } });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.field === "strongBox"));
});

test("a profile's StrongBox keybox is optional but format-checked", () => {
  const ok = validProfile();
  ok.keyboxStrongBox = "strongbox.xml";
  assert.equal(validateConfig(configWith({ p: ok })).ok, true);

  const bad = validProfile();
  bad.keyboxStrongBox = "strongbox.txt";
  const r = validateConfig(configWith({ p: bad }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.field === "keyboxStrongBox"));
});

test("a profile may not name its own keybox as its StrongBox keybox", () => {
  const p = validProfile();
  p.keyboxStrongBox = p.keybox;
  const r = validateConfig(configWith({ p }));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.field === "keyboxStrongBox" && /differ/i.test(e.msg)));
});

test("two profiles may share one StrongBox keybox", () => {
  const a = validProfile(["com.a"]); a.keyboxStrongBox = "sb.xml";
  const b = validProfile(["com.b"]); b.keyboxStrongBox = "sb.xml";
  assert.equal(validateConfig(configWith({ a, b })).ok, true);
});

const cases = [
  [PKG_RE, ["com.foo", "com.foo.bar", "a_b.c", "A9._"], ["", "com foo", "com;rm -rf", "com/foo", "com-foo"]],
  [UID_RE, ["uid:0", "uid:10123", "uid:2000"], ["", "uid:", "uid:x", "uid: 10", "uid:-1", "uid:10.0", "10123", "com.foo"]],
  [PKG_USER_RE, ["com.foo@10", "a_b.c@0", "A9._@999"], ["com.foo", "", "com.foo@", "com.foo@x", "@10", "com.foo@1.0", "com.foo@10@11"]],
  [APP_ENTRY_RE, ["com.foo", "com.foo.bar", "com.foo@10", "com.foo@0", "uid:0", "uid:10123"],
    ["", "uid:", "uid:x", "com foo", "com/foo", "uid:1.0", "com.foo@", "com.foo@x", "@10", "com.foo@10@11", "uid:10@1"]],
  [PROFILE_RE, ["pixel", "a-b_c", "x".repeat(32)], ["", "x".repeat(33), "has space", "bad!", "dot.name"]],
  [KEYBOX_RE, ["keybox.xml", "a-b_c.1.xml"], ["keybox", "keybox.XML", "../x.xml", "a b.xml", "keybox.xml.bak"]],
  [PATCH_RE, ["today", "no", "harvested", "system_property", "2024-01", "2024-12", "2024-01-15", "2024-12-31", "YYYY-MM", "YYYY-MM-05", "YYYY-MM-DD"], ["2024", "2024-1", "2024-1-1", "yesterday", "", "2024-00", "2024-13", "2024-01-00", "2024-01-32", "2024-13-01", "MM-05", "YYYY-13-01"]],
  [OSVER_RE, ["harvested", "system_property", "16", "16.0", "16.0.0", "160000"], ["16.0.0.0", "v16", "", "16."]],
  [MODE_RE, ["patch", "generation"], ["", "Patch", "GENERATION", "patched", "gen", "auto"]],
  [HASH_RE, ["0".repeat(64), "f".repeat(64), "F".repeat(64), "4d7dbe175510629ec6b2e9b725dfbc7fd54199cbae8058f0a8ee1eb61ab2fa65"],
    ["", "0".repeat(63), "0".repeat(65), "g".repeat(64), "0x" + "0".repeat(62), " " + "0".repeat(64)]],
];
for (const [re, good, bad] of cases) {
  test(`regex ${re} accepts its allowed set`, () => {
    for (const g of good) assert.ok(re.test(g), `expected ${re} to accept ${JSON.stringify(g)}`);
  });
  test(`regex ${re} rejects its disallowed set`, () => {
    for (const b of bad) assert.equal(re.test(b), false, `expected ${re} to reject ${JSON.stringify(b)}`);
  });
}

test("validateProfile rejects an all-zero verified boot hash, as the daemon does", () => {
  const p = validProfile();
  p.verifiedBootHash = "0".repeat(64);
  assert.ok(validateProfile("default", p).some((e) => e.field === "verifiedBootHash"));
  p.verifiedBootHash = "f".repeat(64);
  assert.ok(!validateProfile("default", p).some((e) => e.field === "verifiedBootHash"));
});
