var MAX_PAYLOAD_BYTES = 262144;
var ENTROPY_THRESHOLD = 3.8;
var MIN_CONTEXTUAL_SECRET_LEN = 16;
var MAX_SCRATCH_SLOTS = 3;
var DEFAULT_TIMEOUT_SECONDS = 30;
var MIN_TIMEOUT_SECONDS = 5;
var MAX_TIMEOUT_SECONDS = 300;
var TIMEOUT_PRESETS = [15, 30, 60, 120];
var DEFAULT_DANGER_CLASSES = [
  "chromium",
  "firefox",
  "helium",
  "slack",
  "discord",
  "brave",
  "chrome",
  "zen"
];

var RULE_CATALOG = {
  aws_access_key: { label: "AWS Access Key", shortLabel: "AWS" },
  github_token: { label: "GitHub Token", shortLabel: "GitHub" },
  gitlab_pat: { label: "GitLab Token", shortLabel: "GitLab" },
  openai_api_key: { label: "OpenAI API Key", shortLabel: "OpenAI" },
  anthropic_api_key: { label: "Anthropic API Key", shortLabel: "Anthropic" },
  stripe_key: { label: "Stripe Live Key", shortLabel: "Stripe" },
  slack_token: { label: "Slack Token", shortLabel: "Slack" },
  private_key: { label: "Private Key Block", shortLabel: "PrivKey" },
  jwt_token: { label: "JWT / Bearer Token", shortLabel: "JWT" },
  connection_string: { label: "Connection String Secret", shortLabel: "ConnStr" },
  contextual_secret: { label: "High-Entropy Secret", shortLabel: "Secret" }
};

var KNOWN_MASK_PREFIXES = [
  "github_pat_",
  "sk-proj-",
  "sk_live_",
  "rk_live_",
  "sk-ant-",
  "glpat-",
  "xoxb-",
  "xoxp-",
  "Bearer eyJ",
  "ghp_",
  "gho_",
  "AKIA",
  "ASIA",
  "eyJ"
];

function shannonEntropy(text) {
  var value = String(text === undefined || text === null ? "" : text);
  var len = value.length;
  if (len === 0) return 0;

  var counts = {};
  for (var i = 0; i < len; i++) {
    var ch = value.charAt(i);
    counts[ch] = (counts[ch] || 0) + 1;
  }

  var entropy = 0;
  var keys = Object.keys(counts);
  for (var j = 0; j < keys.length; j++) {
    var p = counts[keys[j]] / len;
    entropy -= p * (Math.log(p) / Math.LN2);
  }
  return entropy;
}

function passesEntropyFilter(token, minLen, minEntropy) {
  var value = String(token === undefined || token === null ? "" : token);
  var requiredLen = (minLen !== undefined && minLen !== null) ? Number(minLen) : MIN_CONTEXTUAL_SECRET_LEN;
  var threshold = (minEntropy !== undefined && minEntropy !== null) ? Number(minEntropy) : ENTROPY_THRESHOLD;
  if (!isFinite(requiredLen) || requiredLen < 1) requiredLen = MIN_CONTEXTUAL_SECRET_LEN;
  if (!isFinite(threshold)) threshold = ENTROPY_THRESHOLD;
  return value.length >= requiredLen && shannonEntropy(value) > threshold;
}

function maskSecret(secret, ruleId) {
  var clean = String(secret === undefined || secret === null ? "" : secret)
    .replace(/[\x00-\x1f\x7f]/g, "")
    .trim();
  if (!clean) return "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";

  if (ruleId === "private_key" || /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY/i.test(clean)) {
    var stripped = clean
      .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/gi, "")
      .replace(/-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/gi, "")
      .replace(/[^A-Za-z0-9+/=]/g, "");
    if (stripped.length >= 8) {
      return "PRIVKEY\u2022\u2022\u2022\u2022" + stripped.slice(-4);
    }
    return "PRIVKEY\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
  }

  var normalizedBearer = clean.replace(/^Bearer\s+eyJ/, "Bearer eyJ");
  for (var i = 0; i < KNOWN_MASK_PREFIXES.length; i++) {
    var prefix = KNOWN_MASK_PREFIXES[i];
    if (normalizedBearer.indexOf(prefix) === 0) {
      if (normalizedBearer.length >= prefix.length + 6) {
        return prefix + "\u2022\u2022\u2022\u2022" + normalizedBearer.slice(-4);
      }
      return prefix + "\u2022\u2022\u2022\u2022";
    }
  }

  if (clean.length >= 12) {
    return clean.slice(0, 4) + "\u2022\u2022\u2022\u2022" + clean.slice(-4);
  }
  return "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
}

function sanitizeMaskedPreview(preview) {
  var text = String(preview === undefined || preview === null ? "" : preview)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .trim();
  if (text.length > 40) text = text.slice(0, 40);
  if (text.indexOf("\u2022\u2022\u2022\u2022") === -1) {
    return "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
  }
  return text;
}

function ruleLabel(ruleId, fallbackLabel) {
  var key = String(ruleId || "");
  if (RULE_CATALOG[key]) return RULE_CATALOG[key].label;
  var fb = String(fallbackLabel || "").replace(/[\x00-\x1f\x7f]/g, " ").trim();
  if (fb) return fb.length > 48 ? fb.slice(0, 48) : fb;
  return "Sensitive Secret";
}

function clampTimeout(seconds) {
  var n = parseInt(seconds, 10);
  if (!isFinite(n)) return DEFAULT_TIMEOUT_SECONDS;
  if (n < MIN_TIMEOUT_SECONDS) return MIN_TIMEOUT_SECONDS;
  if (n > MAX_TIMEOUT_SECONDS) return MAX_TIMEOUT_SECONDS;
  return n;
}

function nextTimeoutPreset(current) {
  var cur = clampTimeout(current);
  var idx = TIMEOUT_PRESETS.indexOf(cur);
  if (idx !== -1) {
    return TIMEOUT_PRESETS[(idx + 1) % TIMEOUT_PRESETS.length];
  }
  for (var i = 0; i < TIMEOUT_PRESETS.length; i++) {
    if (TIMEOUT_PRESETS[i] > cur) return TIMEOUT_PRESETS[i];
  }
  return TIMEOUT_PRESETS[0];
}

function formatCountdown(seconds) {
  var raw = Number(seconds);
  if (!isFinite(raw) || raw <= 0) return "0s";
  return Math.ceil(raw) + "s";
}

function isErrorWatcherState(watcherState) {
  return watcherState === "missing_wl_paste" || watcherState === "no_wayland" || watcherState === "error";
}

function formatPillText(armed, remainingSeconds, watcherState, scratchCount, vertical, wipeError, wipePending) {
  if (armed === true) {
    if (wipeError) {
      return vertical ? "\u26A0\n!" : "\u26A0 Retry";
    }
    if (wipePending === true) {
      return vertical ? "\uD83D\uDD11\n\u2026" : "\uD83D\uDD11 \u2026";
    }
    var cd = formatCountdown(remainingSeconds);
    return vertical ? ("\uD83D\uDD11\n" + cd) : ("\uD83D\uDD11 " + cd);
  }
  if (isErrorWatcherState(watcherState)) {
    return "\u26A0";
  }
  var slots = parseInt(scratchCount, 10) || 0;
  if (slots > 0) {
    return vertical ? "\uD83D\uDD11" : ("\uD83D\uDD11 " + slots);
  }
  return "\uD83D\uDD11";
}

function urgencyPhase(armed, remainingSeconds, totalSeconds, watcherState, wipeError) {
  if (armed !== true) {
    return isErrorWatcherState(watcherState) ? "error" : "idle";
  }
  if (wipeError) return "red";
  var rem = Number(remainingSeconds);
  if (!isFinite(rem)) rem = 0;
  var total = Number(totalSeconds);
  if (!isFinite(total) || total <= 0) total = DEFAULT_TIMEOUT_SECONDS;
  var redThreshold = Math.floor(total / 3);
  if (rem <= 10 || rem <= redThreshold) return "red";
  return "amber";
}

function isDangerZoneWindow(windowClass, dangerList) {
  var raw = String(windowClass === undefined || windowClass === null ? "" : windowClass)
    .trim()
    .toLowerCase();
  if (!raw) return false;

  var list = Array.isArray(dangerList) ? dangerList : DEFAULT_DANGER_CLASSES;
  var segments = raw.split(/[.\-_\/:\s]+/);

  for (var i = 0; i < list.length; i++) {
    var entry = String(list[i] === undefined || list[i] === null ? "" : list[i])
      .trim()
      .toLowerCase();
    if (!entry) continue;
    if (raw === entry || segments.indexOf(entry) !== -1) return true;
  }
  return false;
}

function buildNavItems(state) {
  var s = (state && typeof state === "object") ? state : {};
  var items = [];

  if (isErrorWatcherState(s.watcherState)) {
    items.push({
      id: "retry_watcher",
      kind: "action",
      label: "Retry Clipboard Watcher",
      detail: "Re-check wl-paste and Wayland session",
      hash: "",
      ruleId: ""
    });
  }

  if (s.armed === true) {
    var hasWipeError = Boolean(s.wipeError);
    var isWipePending = s.wipePending === true;
    items.push({
      id: "wipe_now",
      kind: "action",
      label: hasWipeError ? "Retry Wipe" : (isWipePending ? "Scrubbing\u2026" : "Wipe Now"),
      detail: hasWipeError
        ? "Selection still holds secret \u2014 retry scrub"
        : "Clear active clipboard & purge history",
      hash: "",
      ruleId: ""
    });
    items.push({
      id: "add_30s",
      kind: "action",
      label: "+30s",
      detail: "Extend auto-scrub countdown by 30 seconds",
      hash: "",
      ruleId: ""
    });
    items.push({
      id: "pin_scratch",
      kind: "action",
      label: "Pin to Ephemeral Vault",
      detail: "Save in runtime-only encrypted slot (max 3)",
      hash: "",
      ruleId: ""
    });
    items.push({
      id: "keep_once",
      kind: "action",
      label: "Keep Once",
      detail: "Ignore this SHA-256 hash for this session",
      hash: "",
      ruleId: ""
    });
    items.push({
      id: "ignore_rule",
      kind: "action",
      label: "Ignore Rule",
      detail: ruleLabel(s.activeRuleId),
      hash: "",
      ruleId: String(s.activeRuleId || "")
    });
  }

  var slots = Array.isArray(s.scratchSlots) ? s.scratchSlots.slice(0, MAX_SCRATCH_SLOTS) : [];
  for (var i = 0; i < slots.length; i++) {
    var slot = slots[i];
    if (!slot || typeof slot !== "object") continue;
    var slotHash = String(slot.hash || "");
    if (!slotHash) continue;
    items.push({
      id: "scratch:" + slotHash,
      kind: "scratch",
      label: sanitizeMaskedPreview(slot.maskedPreview),
      detail: ruleLabel(slot.ruleId, slot.label) + " \u00B7 Copy Once (Sensitive)",
      hash: slotHash,
      ruleId: String(slot.ruleId || "")
    });
  }

  items.push({
    id: "setting_timeout",
    kind: "setting",
    label: "Auto-Scrub Timeout",
    detail: clampTimeout(s.timeoutSeconds) + "s",
    hash: "",
    ruleId: ""
  });

  items.push({
    id: "setting_danger_alerts",
    kind: "setting",
    label: "Danger-Zone Window Alerts",
    detail: s.dangerZoneAlerts !== false ? "On" : "Off",
    hash: "",
    ruleId: ""
  });

  var ignored = Array.isArray(s.ignoredRules) ? s.ignoredRules : [];
  for (var j = 0; j < ignored.length; j++) {
    var ruleId = String(ignored[j] || "").trim();
    if (!ruleId) continue;
    items.push({
      id: "unignore:" + ruleId,
      kind: "unignore",
      label: "Re-enable " + ruleLabel(ruleId),
      detail: ruleId,
      hash: "",
      ruleId: ruleId
    });
  }

  return items;
}

function moveNavIndex(currentIndex, delta, count) {
  var n = parseInt(count, 10) || 0;
  if (n <= 0) return 0;
  var cur = parseInt(currentIndex, 10);
  if (!isFinite(cur)) cur = 0;
  var d = parseInt(delta, 10) || 0;
  return ((cur + d) % n + n) % n;
}

function evaluateWipeResult(ev, expectedSelection) {
  var obj = (ev && typeof ev === "object") ? ev : {};
  var reason = String(obj.reason || "active");
  var selections = (obj.selections && typeof obj.selections === "object" && !Array.isArray(obj.selections))
    ? obj.selections
    : {};
  var selectionNames = Object.keys(selections);
  var selectionRequested = obj.selectionRequested === true || selectionNames.length > 0;

  var historyObj = (obj.history && typeof obj.history === "object") ? obj.history : {};
  var cliphistRemoved = Math.max(0, parseInt(historyObj.cliphistRemoved, 10) || 0);
  var omarchyRemoved = Math.max(0, parseInt(historyObj.omarchyRemoved, 10) || 0);
  var totalHistoryRemoved = Math.max(
    0,
    historyObj.totalRemoved !== undefined
      ? (parseInt(historyObj.totalRemoved, 10) || 0)
      : (cliphistRemoved + omarchyRemoved)
  );

  var cleared = [];
  var preserved = [];
  var alreadyEmpty = [];
  var failed = [];

  for (var i = 0; i < selectionNames.length; i++) {
    var selName = selectionNames[i];
    var entry = selections[selName];
    if (!entry || typeof entry !== "object") {
      failed.push({ selection: selName, error: "Invalid helper response" });
      continue;
    }
    if (entry.confirmedClear === true) {
      if (entry.status === "cleared" || entry.cleared === true) {
        cleared.push(selName);
      } else if (entry.status === "preserved" || entry.preserved === true) {
        preserved.push(selName);
      } else {
        alreadyEmpty.push(selName);
      }
    } else {
      var errText = String(entry.error || "clear failed")
        .replace(/[\x00-\x1f\x7f]/g, " ")
        .trim()
        .slice(0, 96);
      failed.push({ selection: selName, error: errText || "clear failed" });
    }
  }

  var targetSel = expectedSelection ? String(expectedSelection) : "";
  if (reason !== "history_only" && targetSel && !selections[targetSel]) {
    selectionRequested = true;
    failed.push({ selection: targetSel, error: "Missing confirmation for " + targetSel });
  }

  var confirmedClear = selectionRequested && failed.length === 0;
  var errorMessage = failed.length > 0 ? failed[0].error : "";

  var selectionSummary = "";
  if (selectionRequested) {
    if (failed.length > 0) {
      selectionSummary = "Clipboard scrub failed (" + errorMessage + ")";
    } else if (cleared.length > 0) {
      if (cleared.length === 1 && cleared[0] === "clipboard") {
        selectionSummary = "Cleared clipboard selection";
      } else {
        selectionSummary = "Cleared " + cleared.join(", ") + " selection" + (cleared.length === 1 ? "" : "s");
      }
    } else if (preserved.length > 0) {
      selectionSummary = reason === "backstop" ? "" : "Preserved replacement selection";
    } else if (alreadyEmpty.length > 0) {
      selectionSummary = reason === "backstop" ? "" : "Clipboard selection already clear";
    }
  }

  var historySummary = totalHistoryRemoved > 0
    ? ("History removed: " + totalHistoryRemoved + " " + (totalHistoryRemoved === 1 ? "entry" : "entries"))
    : "";

  var banner = "";
  if (selectionSummary && historySummary) {
    banner = selectionSummary + " \u00B7 " + historySummary;
  } else {
    banner = selectionSummary || historySummary;
  }

  return {
    reason: reason,
    selectionRequested: selectionRequested,
    confirmedClear: confirmedClear,
    clearedSelections: cleared,
    preservedSelections: preserved,
    alreadyEmptySelections: alreadyEmpty,
    failedSelections: failed,
    errorMessage: errorMessage,
    historyRemoved: totalHistoryRemoved,
    cliphistRemoved: cliphistRemoved,
    omarchyRemoved: omarchyRemoved,
    selectionSummary: selectionSummary,
    historySummary: historySummary,
    banner: banner
  };
}

function defaultConfig() {
  return {
    version: 1,
    timeoutSeconds: DEFAULT_TIMEOUT_SECONDS,
    dangerZoneAlerts: true,
    dangerZoneClasses: DEFAULT_DANGER_CLASSES.slice(),
    ignoredRules: []
  };
}

function sanitizeStringArray(arr, fallback, lowerCase) {
  if (!Array.isArray(arr)) return fallback.slice();
  var out = [];
  var seen = {};
  for (var i = 0; i < arr.length && out.length < 64; i++) {
    var item = String(arr[i] === undefined || arr[i] === null ? "" : arr[i])
      .replace(/[\x00-\x1f\x7f]/g, "")
      .trim();
    if (lowerCase) item = item.toLowerCase();
    if (!item || item.length > 64 || seen[item]) continue;
    seen[item] = true;
    out.push(item);
  }
  return out;
}

function normalizeConfigObject(parsed) {
  var cfg = defaultConfig();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return cfg;

  if (parsed.timeoutSeconds !== undefined) {
    cfg.timeoutSeconds = clampTimeout(parsed.timeoutSeconds);
  }
  if (typeof parsed.dangerZoneAlerts === "boolean") {
    cfg.dangerZoneAlerts = parsed.dangerZoneAlerts;
  }
  if (Array.isArray(parsed.dangerZoneClasses)) {
    cfg.dangerZoneClasses = sanitizeStringArray(parsed.dangerZoneClasses, DEFAULT_DANGER_CLASSES, true);
  }
  if (Array.isArray(parsed.ignoredRules)) {
    cfg.ignoredRules = sanitizeStringArray(parsed.ignoredRules, [], false);
  }
  return cfg;
}

function parseConfig(rawJson) {
  if (rawJson && typeof rawJson === "object" && !Array.isArray(rawJson)) {
    return normalizeConfigObject(rawJson);
  }
  var text = String(rawJson === undefined || rawJson === null ? "" : rawJson).trim();
  if (!text) return defaultConfig();
  try {
    var parsed = JSON.parse(text);
    return normalizeConfigObject(parsed);
  } catch (e) {
    return defaultConfig();
  }
}

function serializeConfig(configObj) {
  var safe = normalizeConfigObject(configObj);
  var payload = {
    version: 1,
    timeoutSeconds: safe.timeoutSeconds,
    dangerZoneAlerts: safe.dangerZoneAlerts,
    dangerZoneClasses: safe.dangerZoneClasses,
    ignoredRules: safe.ignoredRules
  };
  return JSON.stringify(payload, null, 2) + "\n";
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    MAX_PAYLOAD_BYTES: MAX_PAYLOAD_BYTES,
    ENTROPY_THRESHOLD: ENTROPY_THRESHOLD,
    MIN_CONTEXTUAL_SECRET_LEN: MIN_CONTEXTUAL_SECRET_LEN,
    MAX_SCRATCH_SLOTS: MAX_SCRATCH_SLOTS,
    DEFAULT_TIMEOUT_SECONDS: DEFAULT_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS: MIN_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS: MAX_TIMEOUT_SECONDS,
    TIMEOUT_PRESETS: TIMEOUT_PRESETS,
    DEFAULT_DANGER_CLASSES: DEFAULT_DANGER_CLASSES,
    RULE_CATALOG: RULE_CATALOG,
    shannonEntropy: shannonEntropy,
    passesEntropyFilter: passesEntropyFilter,
    maskSecret: maskSecret,
    sanitizeMaskedPreview: sanitizeMaskedPreview,
    ruleLabel: ruleLabel,
    clampTimeout: clampTimeout,
    nextTimeoutPreset: nextTimeoutPreset,
    formatCountdown: formatCountdown,
    isErrorWatcherState: isErrorWatcherState,
    formatPillText: formatPillText,
    urgencyPhase: urgencyPhase,
    isDangerZoneWindow: isDangerZoneWindow,
    buildNavItems: buildNavItems,
    moveNavIndex: moveNavIndex,
    evaluateWipeResult: evaluateWipeResult,
    defaultConfig: defaultConfig,
    parseConfig: parseConfig,
    serializeConfig: serializeConfig
  };
}
