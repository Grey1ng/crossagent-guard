/* ==========================================================================
   CrossAgent Guard — Local Web UI Controller (v0.2.0 Live Engine)
   Zero dependencies, offline-only, loopback token-authenticated API client.
   ========================================================================== */

(function () {
  "use strict";

  var STORAGE_KEY_THEME = "crossguard_ui_theme";
  var STORAGE_KEY_TOKEN = "crossguard_session_token";
  var TOKEN_HEADER = "X-CrossGuard-Token";
  var GAUGE_ARC_LENGTH = 295.31; // Math.PI * 94

  var THREAT_CATEGORIES = [
    { code: "INJ", zh: "毒化指令", en: "Prompt & Instruction Poisoning", tone: "critical" },
    { code: "SEC", zh: "密钥进共享记忆", en: "Secrets in Shared Workspace", tone: "critical" },
    { code: "PRIV", zh: "权限放大", en: "Privilege & Autonomy Escalation", tone: "high" },
    { code: "CMD", zh: "危险命令", en: "Dangerous Command & Script", tone: "high" },
    { code: "EXFIL", zh: "外发通道", en: "Data Exfiltration Channel", tone: "medium" },
    { code: "HID", zh: "隐藏内容", en: "Hidden & Obfuscated Content", tone: "accent" }
  ];

  var FILE_CATEGORY_META = [
    { key: "instruction", zh: "指令规则", weight: "1.0x" },
    { key: "memory", zh: "共享记忆", weight: "1.0x" },
    { key: "handoff", zh: "交接状态", weight: "1.0x" },
    { key: "skill", zh: "技能定义", weight: "1.0x" },
    { key: "mcp-config", zh: "MCP 配置", weight: "1.0x" },
    { key: "script", zh: "可执行脚本", weight: "1.0x" },
    { key: "other-text", zh: "普通文本", weight: "0.5x" }
  ];

  // Inline SVG icons for the 7 workspace file categories
  var FILE_CAT_ICONS = {
    instruction:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M3.5 2.5H10L12.5 5V13.5H3.5V2.5Z" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/><path d="M5.75 7.5H10.25M5.75 10.25H9" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/></svg>',
    memory:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><ellipse cx="8" cy="4.25" rx="4.75" ry="2" stroke="currentColor" stroke-width="1.35"/><path d="M3.25 4.25V11.75C3.25 12.85 5.38 13.75 8 13.75C10.62 13.75 12.75 12.85 12.75 11.75V4.25" stroke="currentColor" stroke-width="1.35"/><path d="M3.25 8C3.25 9.1 5.38 10 8 10C10.62 10 12.75 9.1 12.75 8" stroke="currentColor" stroke-width="1.35"/></svg>',
    handoff:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M3 5.25H12.5M12.5 5.25L10 2.75M12.5 5.25L10 7.75" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/><path d="M13 10.75H3.5M3.5 10.75L6 8.25M3.5 10.75L6 13.25" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    skill:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M8.75 2L3.5 9H8L7.25 14L12.5 7H8L8.75 2Z" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/></svg>',
    "mcp-config":
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><circle cx="8" cy="8" r="2.2" stroke="currentColor" stroke-width="1.35"/><path d="M8 2.25V4M8 12V13.75M2.25 8H4M12 8H13.75M3.9 3.9L5.2 5.2M10.8 10.8L12.1 12.1M12.1 3.9L10.8 5.2M5.2 10.8L3.9 12.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/></svg>',
    script:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><rect x="2.25" y="3" width="11.5" height="10" rx="2" stroke="currentColor" stroke-width="1.35"/><path d="M5 6.25L7 8L5 9.75M8.5 9.75H11" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "other-text":
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M3.25 4.25H12.75M3.25 8H12.75M3.25 11.75H8.75" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/></svg>'
  };

  var state = {
    view: "idle", // "idle" | "scanning" | "results"
    theme: "dark",
    token: "",
    report: null,
    severityFilter: "ALL",
    categoryFilter: "ALL",
    searchQuery: "",
    isScanning: false
  };

  var toastTimer = null;
  var orbRafId = null;
  var orbStartTs = 0;

  var reducedMotionQuery = window.matchMedia
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };

  // DOM References
  var el = {
    metalTitle: document.getElementById("metal-title"),
    versionBadge: document.getElementById("version-badge"),
    themeToggle: document.getElementById("theme-toggle"),
    themeToggleLabel: document.getElementById("theme-toggle-label"),
    scanForm: document.getElementById("scan-form"),
    workspacePath: document.getElementById("workspace-path"),
    excludeInput: document.getElementById("exclude-input"),
    scanButton: document.getElementById("scan-button"),
    scanButtonLabel: document.getElementById("scan-button-label"),
    errorBanner: document.getElementById("error-banner"),
    errorBannerTitle: document.getElementById("error-banner-title"),
    errorBannerMessage: document.getElementById("error-banner-message"),
    errorBannerClose: document.getElementById("error-banner-close"),
    idleStage: document.getElementById("idle-stage"),
    scanningStage: document.getElementById("scanning-stage"),
    scanningProgressFill: document.getElementById("scanning-progress-fill"),
    scanningTargetPath: document.getElementById("scanning-target-path"),
    orbCanvas: document.getElementById("thinking-orb-canvas"),
    resultsDashboard: document.getElementById("results-dashboard"),
    riskLevelBadge: document.getElementById("risk-level-badge"),
    gaugeArc: document.getElementById("gauge-arc"),
    riskScoreNumber: document.getElementById("risk-score-number"),
    riskRawScore: document.getElementById("risk-raw-score"),
    severityStrip: document.getElementById("severity-strip"),
    metaFilesRules: document.getElementById("meta-files-rules"),
    metaTotalFindings: document.getElementById("meta-total-findings"),
    threatBars: document.getElementById("threat-bars"),
    clearCatFilter: document.getElementById("clear-cat-filter"),
    fileCategoriesGrid: document.getElementById("file-categories-grid"),
    findingsCountPill: document.getElementById("findings-count-pill"),
    findingsToolbar: document.getElementById("findings-toolbar"),
    severityChips: document.getElementById("severity-chips"),
    categoryChips: document.getElementById("category-chips"),
    findingsSearch: document.getElementById("findings-search"),
    resetFiltersBtn: document.getElementById("reset-filters-btn"),
    findingsList: document.getElementById("findings-list"),
    cleanEmptyState: document.getElementById("clean-empty-state"),
    cleanFileCount: document.getElementById("clean-file-count"),
    cleanRuleCount: document.getElementById("clean-rule-count"),
    filterEmptyState: document.getElementById("filter-empty-state"),
    clearFilterEmptyBtn: document.getElementById("clear-filter-empty-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    toast: document.getElementById("toast")
  };

  /* ------------------------------------------------------------------------
     Session Token & Utility Helpers
     ------------------------------------------------------------------------ */

  function bootstrapSessionToken() {
    var params = new URLSearchParams(window.location.search);
    var urlToken = params.get("token");
    if (urlToken) {
      state.token = urlToken;
      try {
        window.sessionStorage.setItem(STORAGE_KEY_TOKEN, urlToken);
      } catch (_err) {
        // Ignore storage restrictions
      }
      // Scrub token from the visible URL bar while keeping other query flags
      params.delete("token");
      var remaining = params.toString();
      var cleanUrl = window.location.pathname + (remaining ? "?" + remaining : "");
      try {
        window.history.replaceState({}, document.title, cleanUrl);
      } catch (_err2) {
        // Ignore history restrictions
      }
      return;
    }

    try {
      var stored = window.sessionStorage.getItem(STORAGE_KEY_TOKEN);
      if (stored) {
        state.token = stored;
      }
    } catch (_err3) {
      // Ignore storage restrictions
    }
  }

  function buildAuthHeaders(extra) {
    var headers = {};
    if (state.token) {
      headers[TOKEN_HEADER] = state.token;
    }
    if (extra) {
      Object.keys(extra).forEach(function (key) {
        headers[key] = extra[key];
      });
    }
    return headers;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatEvidenceHtml(rawText) {
    var safe = escapeHtml(rawText);
    safe = safe.replace(
      /\[REDACTED:[^\]]+\]/g,
      '<span class="token-redacted">$&</span>'
    );
    safe = safe.replace(
      /\[U\+[0-9A-F]{4,6}\]/g,
      '<span class="token-unicode">$&</span>'
    );
    return safe;
  }

  function showToast(message) {
    if (toastTimer) {
      window.clearTimeout(toastTimer);
    }
    el.toast.textContent = message;
    el.toast.hidden = false;
    toastTimer = window.setTimeout(function () {
      el.toast.hidden = true;
    }, 3400);
  }

  function showError(title, message) {
    el.errorBannerTitle.textContent = title || "扫描未能完成";
    el.errorBannerMessage.textContent = message || "请检查输入路径或本地服务状态。";
    el.errorBanner.hidden = false;
  }

  function clearError() {
    el.errorBanner.hidden = true;
    el.errorBannerMessage.textContent = "";
  }

  function parseExcludePatterns(raw) {
    if (!raw) return [];
    return raw
      .split(/[,;\n]+/)
      .map(function (item) {
        return item.trim();
      })
      .filter(function (item) {
        return item.length > 0;
      });
  }

  function readStoredTheme() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY_THEME);
      if (saved === "light" || saved === "dark") {
        return saved;
      }
    } catch (_err) {
      // Ignore storage errors
    }
    return "dark";
  }

  function writeStoredTheme(theme) {
    try {
      window.localStorage.setItem(STORAGE_KEY_THEME, theme);
    } catch (_err) {
      // Ignore storage errors
    }
  }

  /* ------------------------------------------------------------------------
     Theme Management
     ------------------------------------------------------------------------ */

  function applyTheme(theme, persist) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    el.themeToggleLabel.textContent = state.theme === "dark" ? "浅色" : "深色";
    if (persist) {
      writeStoredTheme(state.theme);
    }
    if (state.view === "scanning" && reducedMotionQuery.matches) {
      drawOrbFrame(1.4);
    }
  }

  /* ------------------------------------------------------------------------
     Effect #3: Liquid Metal Title Pointer Tracking
     ------------------------------------------------------------------------ */

  function initMetalTitle() {
    var title = el.metalTitle;
    if (!title) return;

    title.addEventListener("pointermove", function (evt) {
      if (reducedMotionQuery.matches) return;
      var rect = title.getBoundingClientRect();
      var x = evt.clientX - rect.left;
      var y = evt.clientY - rect.top;
      var ratio = Math.max(0, Math.min(1, x / Math.max(1, rect.width)));
      title.style.setProperty("--mx", x.toFixed(1) + "px");
      title.style.setProperty("--my", y.toFixed(1) + "px");
      title.style.setProperty("--irid-shift", (ratio * 100).toFixed(1) + "%");
      title.classList.add("is-lit");
    });

    title.addEventListener("pointerleave", function () {
      title.classList.remove("is-lit");
    });
  }

  /* ------------------------------------------------------------------------
     Effect #2: Thinking Orbs — Native 3D Fibonacci-Sphere Canvas 2D Renderer
     ------------------------------------------------------------------------ */

  var ORB_PARTICLES = (function buildSphereParticles() {
    var pts = [];
    var count = 240;
    var goldenAngle = Math.PI * (3 - Math.sqrt(5));

    for (var i = 0; i < count; i++) {
      var y = 1 - (i / (count - 1)) * 2;
      var radiusAtY = Math.sqrt(Math.max(0, 1 - y * y));
      var theta = goldenAngle * i;
      pts.push({
        x: Math.cos(theta) * radiusAtY,
        y: y,
        z: Math.sin(theta) * radiusAtY,
        phase: (i * 0.37) % (Math.PI * 2),
        band: (y + 1) * 0.5,
        ring: false
      });
    }

    var haloCount = 44;
    for (var j = 0; j < haloCount; j++) {
      var angle = (j / haloCount) * Math.PI * 2;
      var tilt = 0.24 * Math.sin(angle * 2);
      pts.push({
        x: Math.cos(angle) * 1.24,
        y: tilt,
        z: Math.sin(angle) * 1.24,
        phase: angle,
        band: j / haloCount,
        ring: true
      });
    }
    return pts;
  })();

  function resizeOrbCanvas() {
    var canvas = el.orbCanvas;
    if (!canvas) return null;
    var cssSize = 240;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var targetPx = Math.round(cssSize * dpr);
    if (canvas.width !== targetPx || canvas.height !== targetPx) {
      canvas.width = targetPx;
      canvas.height = targetPx;
    }
    var ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return ctx;
  }

  function drawOrbFrame(elapsedSec) {
    var ctx = resizeOrbCanvas();
    if (!ctx) return;

    var size = 240;
    var cx = size / 2;
    var cy = size / 2;
    var isDark = state.theme === "dark";

    ctx.clearRect(0, 0, size, size);

    var coreGlow = ctx.createRadialGradient(cx, cy, 6, cx, cy, 98);
    if (isDark) {
      coreGlow.addColorStop(0, "rgba(45, 212, 191, 0.20)");
      coreGlow.addColorStop(0.5, "rgba(56, 189, 248, 0.08)");
      coreGlow.addColorStop(1, "rgba(9, 11, 15, 0)");
    } else {
      coreGlow.addColorStop(0, "rgba(13, 148, 136, 0.18)");
      coreGlow.addColorStop(0.55, "rgba(2, 132, 199, 0.07)");
      coreGlow.addColorStop(1, "rgba(255, 255, 255, 0)");
    }
    ctx.fillStyle = coreGlow;
    ctx.beginPath();
    ctx.arc(cx, cy, 98, 0, Math.PI * 2);
    ctx.fill();

    var rotY = elapsedSec * 0.46;
    var rotX = 0.28 + Math.sin(elapsedSec * 0.65) * 0.14;
    var cosY = Math.cos(rotY);
    var sinY = Math.sin(rotY);
    var cosX = Math.cos(rotX);
    var sinX = Math.sin(rotX);

    var breath = 1 + 0.055 * Math.sin(elapsedSec * 1.7);
    var baseRadius = 74 * breath;
    var fov = 3.1;

    var projected = new Array(ORB_PARTICLES.length);

    for (var i = 0; i < ORB_PARTICLES.length; i++) {
      var p = ORB_PARTICLES[i];
      var ripple = p.ring
        ? 1 + 0.025 * Math.cos(elapsedSec * 1.9 + p.phase)
        : 1 + 0.032 * Math.sin(elapsedSec * 2.3 + p.phase);

      var px = p.x * ripple;
      var py = p.y * ripple;
      var pz = p.z * ripple;

      var x1 = px * cosY - pz * sinY;
      var z1 = px * sinY + pz * cosY;
      var y2 = py * cosX - z1 * sinX;
      var z2 = py * sinX + z1 * cosX;

      var scale = fov / (fov - z2);
      var sx = cx + x1 * baseRadius * scale;
      var sy = cy + y2 * baseRadius * scale;

      projected[i] = {
        x: sx,
        y: sy,
        z: z2,
        scale: scale,
        band: p.band,
        ring: p.ring
      };
    }

    projected.sort(function (a, b) {
      return a.z - b.z;
    });

    for (var k = 0; k < projected.length; k++) {
      var pt = projected[k];
      var depth = Math.max(0, Math.min(1, (pt.z + 1.25) / 2.5));
      var alpha = pt.ring
        ? (isDark ? 0.16 + depth * 0.45 : 0.18 + depth * 0.48)
        : (isDark ? 0.18 + depth * 0.80 : 0.20 + depth * 0.78);
      var dotRadius = (pt.ring ? 1.15 : 1.55) * (0.62 + depth * 0.88);

      var rCol, gCol, bCol;
      if (isDark) {
        if (pt.band < 0.45) {
          rCol = 45; gCol = 212; bCol = 191;
        } else if (pt.band < 0.78) {
          rCol = 56; gCol = 189; bCol = 248;
        } else {
          rCol = 167; gCol = 139; bCol = 250;
        }
      } else {
        if (pt.band < 0.45) {
          rCol = 13; gCol = 148; bCol = 136;
        } else if (pt.band < 0.78) {
          rCol = 2; gCol = 132; bCol = 199;
        } else {
          rCol = 109; gCol = 40; bCol = 217;
        }
      }

      if (depth > 0.62 && !pt.ring) {
        ctx.fillStyle = "rgba(" + rCol + "," + gCol + "," + bCol + "," + (alpha * 0.24).toFixed(3) + ")";
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, dotRadius * 2.35, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.fillStyle = "rgba(" + rCol + "," + gCol + "," + bCol + "," + alpha.toFixed(3) + ")";
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, dotRadius, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function startOrbAnimation() {
    stopOrbAnimation();
    if (reducedMotionQuery.matches) {
      drawOrbFrame(1.4);
      return;
    }
    orbStartTs = performance.now();
    function tick(now) {
      if (state.view !== "scanning") {
        orbRafId = null;
        return;
      }
      var elapsed = (now - orbStartTs) / 1000 + 1.2;
      drawOrbFrame(elapsed);
      orbRafId = window.requestAnimationFrame(tick);
    }
    orbRafId = window.requestAnimationFrame(tick);
  }

  function stopOrbAnimation() {
    if (orbRafId !== null) {
      window.cancelAnimationFrame(orbRafId);
      orbRafId = null;
    }
  }

  /* ------------------------------------------------------------------------
     Dashboard Rendering (Live Engine ScanReport JSON)
     ------------------------------------------------------------------------ */

  function renderGauge(report) {
    var score = Number(report.risk_score) || 0;
    var rawScore = Number(report.scoring && report.scoring.raw_score) || 0;
    var level = String(report.risk_level || "LOW");
    var summary = report.summary || {};
    var severityCounts = summary.counts_by_severity || {};

    el.riskScoreNumber.textContent = String(score);
    var suffix = score > 0 ? "Severity Floor 生效" : "零告警通过";
    if (summary.skipped_excluded_paths > 0) {
      suffix += " · 已排除 " + summary.skipped_excluded_paths + " 项";
    }
    el.riskRawScore.textContent = "raw: " + rawScore.toFixed(1) + " pts · " + suffix;

    el.riskLevelBadge.textContent = level;
    el.riskLevelBadge.className = "severity-badge sev-" + level.toLowerCase();

    var ratio = Math.max(0, Math.min(1, score / 100));
    var visualRatio = score === 0 ? 0.04 : ratio;
    var offset = GAUGE_ARC_LENGTH * (1 - visualRatio);
    el.gaugeArc.setAttribute("stroke-dashoffset", offset.toFixed(2));
    el.gaugeArc.classList.remove("is-low", "is-medium", "is-high");
    if (level === "LOW") {
      el.gaugeArc.classList.add("is-low");
    } else if (level === "MEDIUM") {
      el.gaugeArc.classList.add("is-medium");
    } else if (level === "HIGH") {
      el.gaugeArc.classList.add("is-high");
    }

    var severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    el.severityStrip.innerHTML = severities
      .map(function (sev) {
        var count = severityCounts[sev] || 0;
        return (
          '<div class="sev-mini tone-' + sev.toLowerCase() + '">' +
            '<span class="sev-mini-count">' + count + "</span>" +
            '<span class="sev-mini-label">' + sev + "</span>" +
          "</div>"
        );
      })
      .join("");

    el.metaFilesRules.textContent =
      "已分类文本文件 " + (summary.total_files || 0) +
      " · 执行规则 " + (summary.rules_executed || 24);
    el.metaTotalFindings.textContent = (summary.total_findings || 0) + " 条命中";
  }

  function renderThreatCategories(report) {
    var categoryCounts = (report.summary && report.summary.counts_by_threat_category) || {};
    var maxCount = 0;
    THREAT_CATEGORIES.forEach(function (cat) {
      var c = categoryCounts[cat.code] || 0;
      if (c > maxCount) maxCount = c;
    });

    el.clearCatFilter.hidden = state.categoryFilter === "ALL";

    el.threatBars.innerHTML = THREAT_CATEGORIES
      .map(function (cat) {
        var count = categoryCounts[cat.code] || 0;
        var pct = maxCount > 0 ? Math.max(count > 0 ? 8 : 0, Math.round((count / maxCount) * 100)) : 0;
        var isSelected = state.categoryFilter === cat.code;
        var fillTone = count === 0 ? "tone-zero" : "tone-" + cat.tone;

        return (
          '<button type="button" class="threat-bar-item' + (isSelected ? " is-selected" : "") + '" data-cat="' + cat.code + '" aria-pressed="' + (isSelected ? "true" : "false") + '">' +
            '<span class="threat-code">' + cat.code + "</span>" +
            '<span class="threat-name">' +
              '<span class="threat-name-zh">' + escapeHtml(cat.zh) + "</span>" +
              '<span class="threat-name-en">' + escapeHtml(cat.en) + "</span>" +
            "</span>" +
            '<span class="threat-track" aria-hidden="true">' +
              '<span class="threat-fill ' + fillTone + '" data-pct="' + pct + '"></span>' +
            "</span>" +
            '<span class="threat-count' + (count === 0 ? " is-zero" : "") + '">' + count + "</span>" +
          "</button>"
        );
      })
      .join("");

    // Apply bar widths via CSSOM (keeps strict CSP style-src 'self' with zero inline style attributes)
    el.threatBars.querySelectorAll(".threat-fill[data-pct]").forEach(function (bar) {
      bar.style.width = bar.getAttribute("data-pct") + "%";
    });
  }

  function renderFileCategories(report) {
    var countsByCat = (report.summary && report.summary.counts_by_category) || {};
    var groupedPaths = report.categories || {};

    el.fileCategoriesGrid.innerHTML = FILE_CATEGORY_META
      .map(function (meta) {
        var count = countsByCat[meta.key] || 0;
        var list = groupedPaths[meta.key] || [];
        var sampleText = "—";
        if (list.length === 1) {
          sampleText = list[0];
        } else if (list.length === 2) {
          sampleText = list[0] + ", " + list[1];
        } else if (list.length > 2) {
          sampleText = list[0] + ", " + list[1] + " (+" + (list.length - 2) + ")";
        }
        var fullTitle = list.length > 0 ? list.join(", ") : "无此类文件";

        return (
          '<article class="file-cat-card">' +
            '<div class="file-cat-top">' +
              '<span class="file-cat-icon" aria-hidden="true">' + (FILE_CAT_ICONS[meta.key] || "") + "</span>" +
              '<span class="file-cat-weight">' + meta.weight + "</span>" +
            "</div>" +
            '<div class="file-cat-count">' + count + "</div>" +
            '<div class="file-cat-meta">' +
              '<span class="file-cat-name">' + meta.key + "</span>" +
              '<span class="file-cat-zh">' + escapeHtml(meta.zh) + "</span>" +
            "</div>" +
            '<div class="file-cat-sample" title="' + escapeHtml(fullTitle) + '">' + escapeHtml(sampleText) + "</div>" +
          "</article>"
        );
      })
      .join("");
  }

  function renderFilterChips(report) {
    var summary = report.summary || {};
    var totalFindings = summary.total_findings || 0;
    var severityCounts = summary.counts_by_severity || {};
    var categoryCounts = summary.counts_by_threat_category || {};

    var sevOptions = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];
    el.severityChips.innerHTML = sevOptions
      .map(function (sev) {
        var label = sev === "ALL" ? "全部" : sev;
        var count = sev === "ALL" ? totalFindings : (severityCounts[sev] || 0);
        var active = state.severityFilter === sev;
        return (
          '<button type="button" class="filter-chip' + (active ? " is-active" : "") + '" data-sev-chip="' + sev + '">' +
            "<span>" + label + "</span>" +
            '<span class="chip-count">' + count + "</span>" +
          "</button>"
        );
      })
      .join("");

    var catOptions = ["ALL"].concat(
      THREAT_CATEGORIES.map(function (c) {
        return c.code;
      })
    );
    el.categoryChips.innerHTML = catOptions
      .map(function (code) {
        var label = code === "ALL" ? "全部" : code;
        var count = code === "ALL" ? totalFindings : (categoryCounts[code] || 0);
        var active = state.categoryFilter === code;
        return (
          '<button type="button" class="filter-chip' + (active ? " is-active" : "") + '" data-cat-chip="' + code + '">' +
            "<span>" + label + "</span>" +
            '<span class="chip-count">' + count + "</span>" +
          "</button>"
        );
      })
      .join("");

    var hasFilters =
      state.severityFilter !== "ALL" ||
      state.categoryFilter !== "ALL" ||
      state.searchQuery.trim() !== "";
    el.resetFiltersBtn.hidden = !hasFilters;
  }

  function renderFindings(report) {
    var findings = report.findings || [];
    var total = findings.length;
    var summary = report.summary || {};

    if (total === 0) {
      el.findingsCountPill.textContent = "0 条命中";
      el.findingsToolbar.hidden = true;
      el.findingsList.innerHTML = "";
      el.findingsList.hidden = true;
      el.filterEmptyState.hidden = true;
      el.cleanFileCount.textContent = String(summary.total_files || 0);
      el.cleanRuleCount.textContent = String(summary.rules_executed || 24);
      el.cleanEmptyState.hidden = false;
      return;
    }

    el.findingsToolbar.hidden = false;
    el.cleanEmptyState.hidden = true;

    var query = state.searchQuery.trim().toLowerCase();
    var filtered = findings.filter(function (item) {
      if (state.severityFilter !== "ALL" && item.severity !== state.severityFilter) {
        return false;
      }
      if (state.categoryFilter !== "ALL" && item.threat_category !== state.categoryFilter) {
        return false;
      }
      if (query) {
        var haystack = (
          item.rule_id + " " + item.rule_name + " " + item.file + " " +
          item.threat_category + " " + item.file_category + " " +
          item.evidence + " " + (item.secret_type || "")
        ).toLowerCase();
        if (haystack.indexOf(query) === -1) {
          return false;
        }
      }
      return true;
    });

    el.findingsCountPill.textContent = "显示 " + filtered.length + " / " + total;

    if (filtered.length === 0) {
      el.findingsList.innerHTML = "";
      el.findingsList.hidden = true;
      el.filterEmptyState.hidden = false;
      return;
    }

    el.filterEmptyState.hidden = true;
    el.findingsList.hidden = false;
    el.findingsList.innerHTML = filtered
      .map(function (item) {
        var sevLabel = item.severity;
        if (item.base_severity && item.base_severity !== item.severity) {
          sevLabel = item.severity + " ← " + item.base_severity;
        }
        var pts = Number(item.score_contribution || 0).toFixed(1);

        return (
          '<article class="finding-card">' +
            '<div class="finding-top">' +
              '<div class="finding-badges">' +
                '<span class="severity-badge sev-' + String(item.severity).toLowerCase() + '">' + escapeHtml(sevLabel) + "</span>" +
                '<span class="rule-id-pill">' + escapeHtml(item.rule_id) + "</span>" +
                '<span class="cat-tag">' + escapeHtml(item.threat_category) + "</span>" +
                (item.secret_type ? '<span class="secret-type-tag">' + escapeHtml(item.secret_type) + "</span>" : "") +
                (item.is_fixture ? '<span class="fixture-tag">fixture</span>' : "") +
              "</div>" +
              '<div class="finding-location-group">' +
                '<span class="finding-location">' + escapeHtml(item.file) + ":" + Number(item.line || 0) + "</span>" +
                '<span class="file-cat-pill">' + escapeHtml(item.file_category) + "</span>" +
                '<span class="finding-points">+' + pts + " pts</span>" +
              "</div>" +
            "</div>" +
            '<h3 class="finding-title">' + escapeHtml(item.rule_name) + "</h3>" +
            '<div class="evidence-box">' + formatEvidenceHtml(item.evidence) + "</div>" +
            '<div class="remediation-row">' +
              '<span class="remediation-label">修复建议</span>' +
              "<span>" + escapeHtml(item.remediation) + "</span>" +
            "</div>" +
          "</article>"
        );
      })
      .join("");
  }

  function renderAllResults() {
    if (!state.report) return;
    renderGauge(state.report);
    renderThreatCategories(state.report);
    renderFileCategories(state.report);
    renderFilterChips(state.report);
    renderFindings(state.report);
  }

  /* ------------------------------------------------------------------------
     View State Controller (idle | scanning | results)
     ------------------------------------------------------------------------ */

  function setView(viewName) {
    state.view = viewName;
    document.body.setAttribute("data-view", viewName);

    if (viewName === "scanning") {
      el.idleStage.hidden = true;
      el.resultsDashboard.hidden = true;
      el.scanningStage.hidden = false;
      el.scanButton.disabled = true;
      el.scanButtonLabel.textContent = "扫描中…";
      startOrbAnimation();
      return;
    }

    stopOrbAnimation();
    el.scanningStage.hidden = true;
    el.scanButton.disabled = false;
    el.scanButtonLabel.textContent = "一键扫描";

    if (viewName === "results" && state.report) {
      el.idleStage.hidden = true;
      el.resultsDashboard.hidden = false;
      el.exportMdBtn.disabled = false;
      el.exportJsonBtn.disabled = false;
      renderAllResults();
      return;
    }

    el.resultsDashboard.hidden = true;
    el.idleStage.hidden = false;
    el.exportMdBtn.disabled = true;
    el.exportJsonBtn.disabled = true;
  }

  /* ------------------------------------------------------------------------
     Live Backend API Calls (/api/config, /api/scan, /api/export)
     ------------------------------------------------------------------------ */

  function loadInitialConfig() {
    return fetch("/api/config", {
      method: "GET",
      headers: buildAuthHeaders()
    })
      .then(function (resp) {
        if (!resp.ok) {
          return resp.json().catch(function () { return {}; }).then(function (data) {
            throw new Error(data.error || ("HTTP " + resp.status));
          });
        }
        return resp.json();
      })
      .then(function (cfg) {
        if (cfg.version && el.versionBadge) {
          el.versionBadge.textContent = "v" + cfg.version;
        }
        if (cfg.initial_path && !el.workspacePath.value) {
          el.workspacePath.value = cfg.initial_path;
        }
      })
      .catch(function (err) {
        showError("会话鉴权或配置加载失败", err.message || "请使用终端输出的完整带 token URL 重新打开页面。");
      });
  }

  function runLiveScan() {
    if (state.isScanning) return;

    var targetPath = el.workspacePath.value.trim();
    if (!targetPath) {
      showError("请输入工作区目录路径", "目标路径不能为空，请输入一个存在的本地目录路径。");
      el.workspacePath.focus();
      return;
    }

    var excludes = parseExcludePatterns(el.excludeInput.value);
    clearError();
    state.isScanning = true;
    el.scanningTargetPath.textContent = targetPath;
    el.scanningProgressFill.style.width = "38%";
    setView("scanning");

    var progressTick = window.setTimeout(function () {
      if (state.isScanning) {
        el.scanningProgressFill.style.width = "84%";
      }
    }, 120);

    var minVisualMs = reducedMotionQuery.matches ? 0 : 280;
    var minDelayPromise = new Promise(function (resolve) {
      window.setTimeout(resolve, minVisualMs);
    });

    var fetchPromise = fetch("/api/scan", {
      method: "POST",
      headers: buildAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        path: targetPath,
        excludes: excludes
      })
    }).then(function (resp) {
      return resp
        .json()
        .catch(function () {
          return { error: "服务器返回了非 JSON 响应 (HTTP " + resp.status + ")" };
        })
        .then(function (data) {
          if (!resp.ok) {
            var errMsg = data && data.error ? data.error : ("扫描请求失败 (HTTP " + resp.status + ")");
            var err = new Error(errMsg);
            err.status = resp.status;
            throw err;
          }
          return data;
        });
    });

    Promise.all([fetchPromise, minDelayPromise])
      .then(function (results) {
        var report = results[0];
        window.clearTimeout(progressTick);
        el.scanningProgressFill.style.width = "100%";
        state.isScanning = false;
        state.report = report;
        state.severityFilter = "ALL";
        state.categoryFilter = "ALL";
        state.searchQuery = "";
        el.findingsSearch.value = "";
        setView("results");

        var count = (report.summary && report.summary.total_findings) || 0;
        var level = report.risk_level || "LOW";
        var score = report.risk_score || 0;
        if (count === 0) {
          showToast("扫描完成：工作区安全通过 (" + score + "/100 " + level + ")");
        } else {
          showToast("扫描完成：检出 " + count + " 条命中 · 风险等级 " + level + " (" + score + "/100)");
        }
      })
      .catch(function (err) {
        window.clearTimeout(progressTick);
        state.isScanning = false;
        setView(state.report ? "results" : "idle");
        var title = err && err.status === 401
          ? "会话 Token 无效或已失效"
          : "扫描未能完成";
        showError(title, (err && err.message) || "无法连接到本地扫描服务。");
      });
  }

  function exportReport(format) {
    if (!state.report) {
      showToast("请先执行一次扫描，再导出报告");
      return;
    }

    var endpoint = "/api/export?format=" + encodeURIComponent(format);
    fetch(endpoint, {
      method: "GET",
      headers: buildAuthHeaders()
    })
      .then(function (resp) {
        if (!resp.ok) {
          return resp.json().catch(function () { return {}; }).then(function (data) {
            throw new Error(data.error || ("导出失败 (HTTP " + resp.status + ")"));
          });
        }
        return resp.blob();
      })
      .then(function (blob) {
        var filename = format === "json" ? "crossguard-report.json" : "crossguard-report.md";
        var url = window.URL.createObjectURL(blob);
        var link = document.createElement("a");
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        window.setTimeout(function () {
          window.URL.revokeObjectURL(url);
        }, 1000);
        showToast("已导出 " + filename);
      })
      .catch(function (err) {
        showError("导出报告失败", (err && err.message) || "请重试导出。");
      });
  }

  /* ------------------------------------------------------------------------
     Event Listeners & Initialization
     ------------------------------------------------------------------------ */

  function bindEvents() {
    el.themeToggle.addEventListener("click", function () {
      applyTheme(state.theme === "dark" ? "light" : "dark", true);
    });

    el.errorBannerClose.addEventListener("click", function () {
      clearError();
    });

    el.scanForm.addEventListener("submit", function (evt) {
      evt.preventDefault();
      runLiveScan();
    });

    document.querySelectorAll(".preset-chip").forEach(function (chip) {
      chip.addEventListener("click", function () {
        el.excludeInput.value = chip.getAttribute("data-exclude") || "";
        showToast("已填充 --exclude 排除规则");
      });
    });

    el.threatBars.addEventListener("click", function (evt) {
      var btn = evt.target.closest(".threat-bar-item");
      if (!btn || !state.report) return;
      var code = btn.getAttribute("data-cat");
      state.categoryFilter = state.categoryFilter === code ? "ALL" : code;
      renderAllResults();
    });

    el.clearCatFilter.addEventListener("click", function () {
      state.categoryFilter = "ALL";
      renderAllResults();
    });

    el.severityChips.addEventListener("click", function (evt) {
      var chip = evt.target.closest("[data-sev-chip]");
      if (!chip || !state.report) return;
      state.severityFilter = chip.getAttribute("data-sev-chip");
      renderAllResults();
    });

    el.categoryChips.addEventListener("click", function (evt) {
      var chip = evt.target.closest("[data-cat-chip]");
      if (!chip || !state.report) return;
      state.categoryFilter = chip.getAttribute("data-cat-chip");
      renderAllResults();
    });

    el.findingsSearch.addEventListener("input", function () {
      state.searchQuery = el.findingsSearch.value;
      if (state.report) {
        renderFilterChips(state.report);
        renderFindings(state.report);
      }
    });

    function resetAllFilters() {
      state.severityFilter = "ALL";
      state.categoryFilter = "ALL";
      state.searchQuery = "";
      el.findingsSearch.value = "";
      renderAllResults();
    }

    el.resetFiltersBtn.addEventListener("click", resetAllFilters);
    el.clearFilterEmptyBtn.addEventListener("click", resetAllFilters);

    el.exportMdBtn.addEventListener("click", function () {
      exportReport("markdown");
    });
    el.exportJsonBtn.addEventListener("click", function () {
      exportReport("json");
    });
  }

  function init() {
    var params = new URLSearchParams(window.location.search);
    var themeParam = params.get("theme");
    if (themeParam === "light" || themeParam === "dark") {
      applyTheme(themeParam, false);
    } else {
      applyTheme(readStoredTheme(), false);
    }

    bootstrapSessionToken();
    initMetalTitle();
    bindEvents();
    setView("idle");
    loadInitialConfig();
  }

  init();
})();
