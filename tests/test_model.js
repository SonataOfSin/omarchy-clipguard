const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const Model = require(path.join(__dirname, "..", "Model.js"));

test("shannonEntropy and passesEntropyFilter distinguish real secrets from placeholders", () => {
  assert.equal(Model.shannonEntropy(""), 0);
  assert.equal(Model.shannonEntropy("aaaaaaaaaaaaaaaaaaaa"), 0);
  assert.equal(Model.passesEntropyFilter("aaaaaaaaaaaaaaaaaaaa"), false);
  assert.equal(Model.passesEntropyFilter("your_api_key_here"), false);
  assert.equal(Model.passesEntropyFilter("Ab3$xYz9!qW2"), false); // < 16 chars
  assert.ok(Model.shannonEntropy("rT9#kLm4$pQ7!vX2zN8") > 3.8);
  assert.equal(Model.passesEntropyFilter("rT9#kLm4$pQ7!vX2zN8"), true);
});

test("maskSecret formats known prefixes, PEM blocks, and short strings safely", () => {
  assert.equal(Model.maskSecret("ghp_" + "1234567890abcdef9a2f", "github_token"), "ghp_\u2022\u2022\u2022\u20229a2f");
  assert.equal(Model.maskSecret("AKIA" + "IOSFODNN7EXAMPLE", "aws_access_key"), "AKIA\u2022\u2022\u2022\u2022MPLE");
  assert.equal(Model.maskSecret("sk-ant-" + "api03-AbCdEf1234567890ZyXw", "anthropic_api_key"), "sk-ant-\u2022\u2022\u2022\u2022ZyXw");
  assert.equal(Model.maskSecret("sk_live_" + "51AbCdEfGhIjKlMnOpQr91", "stripe_key"), "sk_live_\u2022\u2022\u2022\u2022Qr91");
  assert.equal(Model.maskSecret("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234", "jwt_token"), "Bearer eyJ\u2022\u2022\u2022\u20221234");
  assert.equal(
    Model.maskSecret(
      "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----",
      "private_key"
    ),
    "PRIVKEY\u2022\u2022\u2022\u2022bmU="
  );
  assert.equal(Model.maskSecret("short", "contextual_secret"), "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022");
  assert.equal(Model.sanitizeMaskedPreview("ghp_\n\t\u2022\u2022\u2022\u20229a2f"), "ghp_ \u2022\u2022\u2022\u20229a2f");
  assert.equal(Model.sanitizeMaskedPreview("unmasked_raw_text"), "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022");
});

test("countdown, pill formatting, and urgency phases", () => {
  assert.equal(Model.formatCountdown(28), "28s");
  assert.equal(Model.formatCountdown(0), "0s");
  assert.equal(Model.formatCountdown(-5), "0s");

  assert.equal(Model.formatPillText(true, 28, "watching", 0, false), "\uD83D\uDD11 28s");
  assert.equal(Model.formatPillText(true, 28, "watching", 0, true), "\uD83D\uDD11\n28s");
  assert.equal(Model.formatPillText(false, 0, "missing_wl_paste", 0, false), "\u26A0");
  assert.equal(Model.formatPillText(false, 0, "watching", 2, false), "\uD83D\uDD11 2");
  assert.equal(Model.formatPillText(false, 0, "watching", 0, false), "\uD83D\uDD11");

  assert.equal(Model.urgencyPhase(false, 0, 30, "watching"), "idle");
  assert.equal(Model.urgencyPhase(false, 0, 30, "missing_wl_paste"), "error");
  assert.equal(Model.urgencyPhase(true, 28, 30, "watching"), "amber");
  assert.equal(Model.urgencyPhase(true, 10, 30, "watching"), "red");
  assert.equal(Model.urgencyPhase(true, 5, 60, "watching"), "red");
});

test("isDangerZoneWindow matches browsers and chat apps but not terminals", () => {
  assert.equal(Model.isDangerZoneWindow("chromium"), true);
  assert.equal(Model.isDangerZoneWindow("org.mozilla.firefox"), true);
  assert.equal(Model.isDangerZoneWindow("helium"), true);
  assert.equal(Model.isDangerZoneWindow("com.slack.Slack"), true);
  assert.equal(Model.isDangerZoneWindow("com.discordapp.Discord"), true);
  assert.equal(Model.isDangerZoneWindow("kitty"), false);
  assert.equal(Model.isDangerZoneWindow("Alacritty"), false);
  assert.equal(Model.isDangerZoneWindow(""), false);
});

test("keyboard navigation model builds items and wraps cursor index", () => {
  const items = Model.buildNavItems({
    armed: true,
    watcherState: "watching",
    activeRuleId: "github_token",
    scratchSlots: [
      { hash: "abc123", ruleId: "aws_access_key", label: "AWS Access Key", maskedPreview: "AKIA\u2022\u2022\u2022\u2022MPLE" }
    ],
    ignoredRules: ["slack_token"],
    timeoutSeconds: 30,
    dangerZoneAlerts: true
  });

  const ids = items.map((i) => i.id);
  assert.deepEqual(ids, [
    "wipe_now",
    "add_30s",
    "pin_scratch",
    "keep_once",
    "ignore_rule",
    "scratch:abc123",
    "setting_timeout",
    "setting_danger_alerts",
    "unignore:slack_token"
  ]);

  assert.equal(Model.moveNavIndex(0, -1, ids.length), ids.length - 1);
  assert.equal(Model.moveNavIndex(ids.length - 1, 1, ids.length), 0);
  assert.equal(Model.moveNavIndex(3, 1, 0), 0);
});

test("parseConfig and serializeConfig strip all secret/ephemeral fields", () => {
  const parsed = Model.parseConfig(JSON.stringify({
    timeoutSeconds: 999,
    dangerZoneAlerts: false,
    ignoredRules: ["github_token", "github_token", "aws_access_key"],
    secret: "ghp_SHOULD_BE_STRIPPED",
    hash: "deadbeef",
    scratchSlots: [{ hash: "deadbeef" }]
  }));

  assert.equal(parsed.timeoutSeconds, 300);
  assert.equal(parsed.dangerZoneAlerts, false);
  assert.deepEqual(parsed.ignoredRules, ["github_token", "aws_access_key"]);
  assert.equal(parsed.secret, undefined);
  assert.equal(parsed.hash, undefined);
  assert.equal(parsed.scratchSlots, undefined);

  const serialized = Model.serializeConfig({
    timeoutSeconds: 60,
    dangerZoneAlerts: true,
    ignoredRules: ["jwt_token"],
    secret: "raw_secret_must_never_serialize",
    maskedPreview: "ghp_\u2022\u2022\u2022\u20229a2f",
    scratchSlots: ["bad"]
  });
  assert.equal(serialized.includes("raw_secret_must_never_serialize"), false);
  assert.equal(serialized.includes("maskedPreview"), false);
  assert.equal(serialized.includes("scratchSlots"), false);
  const obj = JSON.parse(serialized);
  assert.deepEqual(Object.keys(obj).sort(), [
    "dangerZoneAlerts",
    "dangerZoneClasses",
    "ignoredRules",
    "timeoutSeconds",
    "version"
  ]);
});

test("evaluateWipeResult separates selection scrub from history removal and fails closed", () => {
  // 1. Selection clear fails even though history purged 2 entries -> must NOT report clipboard scrubbed
  const failedWithHistory = Model.evaluateWipeResult(
    {
      reason: "active",
      selectionRequested: true,
      selections: {
        clipboard: {
          status: "error",
          cleared: false,
          confirmedClear: false,
          preserved: false,
          error: "wl-copy not found"
        }
      },
      history: { cliphistRemoved: 1, omarchyRemoved: 1, totalRemoved: 2 }
    },
    "clipboard"
  );
  assert.equal(failedWithHistory.confirmedClear, false);
  assert.equal(failedWithHistory.errorMessage, "wl-copy not found");
  assert.equal(failedWithHistory.historyRemoved, 2);
  assert.equal(
    failedWithHistory.banner,
    "Clipboard scrub failed (wl-copy not found) \u00B7 History removed: 2 entries"
  );

  // 2. History-only purge never claims active clipboard was scrubbed
  const histOnly = Model.evaluateWipeResult(
    {
      reason: "history_only",
      selectionRequested: false,
      selections: {},
      history: { cliphistRemoved: 1, omarchyRemoved: 0, totalRemoved: 1 }
    },
    ""
  );
  assert.equal(histOnly.selectionRequested, false);
  assert.equal(histOnly.confirmedClear, false);
  assert.equal(histOnly.banner, "History removed: 1 entry");

  // 3. Confirmed clear with history removal reports both separately
  const cleanSuccess = Model.evaluateWipeResult(
    {
      reason: "active",
      selectionRequested: true,
      selections: {
        clipboard: {
          status: "cleared",
          cleared: true,
          confirmedClear: true,
          preserved: false,
          error: ""
        }
      },
      history: { cliphistRemoved: 0, omarchyRemoved: 1, totalRemoved: 1 }
    },
    "clipboard"
  );
  assert.equal(cleanSuccess.confirmedClear, true);
  assert.equal(cleanSuccess.banner, "Cleared clipboard selection \u00B7 History removed: 1 entry");

  // 4. Preserved replacement selection disarms cleanly without claiming a clear
  const preservedActive = Model.evaluateWipeResult(
    {
      reason: "active",
      selectionRequested: true,
      selections: {
        clipboard: {
          status: "preserved",
          cleared: false,
          confirmedClear: true,
          preserved: true,
          error: ""
        }
      },
      history: { totalRemoved: 0 }
    },
    "clipboard"
  );
  assert.equal(preservedActive.confirmedClear, true);
  assert.equal(preservedActive.banner, "Preserved replacement selection");

  // 5. Missing expected selection fails closed
  const missingTarget = Model.evaluateWipeResult(
    {
      reason: "active",
      selectionRequested: true,
      selections: {},
      history: { totalRemoved: 3 }
    },
    "clipboard"
  );
  assert.equal(missingTarget.confirmedClear, false);
});

test("wipeError and wipePending keep warning urgent and expose Retry Wipe action", () => {
  assert.equal(Model.urgencyPhase(true, 25, 30, "watching", "wl-copy not found"), "red");
  assert.equal(Model.formatPillText(true, 0, "watching", 0, false, "wl-copy not found", false), "\u26A0 Retry");
  assert.equal(Model.formatPillText(true, 0, "watching", 0, false, "", true), "\uD83D\uDD11 \u2026");

  const items = Model.buildNavItems({
    armed: true,
    watcherState: "watching",
    activeRuleId: "github_token",
    wipeError: "wl-copy not found",
    scratchSlots: [],
    ignoredRules: [],
    timeoutSeconds: 30,
    dangerZoneAlerts: true
  });
  assert.equal(items[0].id, "wipe_now");
  assert.equal(items[0].label, "Retry Wipe");
});
