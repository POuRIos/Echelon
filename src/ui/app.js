(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));
  }

  let activeInputCancel = null;

  function askInputModal(title, defaultVal = "") {
    return new Promise((resolve) => {
      const modal = $("inputModal");
      const inp = $("inputModalValue");
      const titleEl = $("inputModalTitle");
      if (!modal || !inp) {
        resolve(null);
        return;
      }
      titleEl.textContent = title || "Input";
      inp.value = defaultVal || "";
      modal.hidden = false;
      inp.focus();
      inp.select();
      const cleanup = (val) => {
        activeInputCancel = null;
        modal.hidden = true;
        $("inputModalOk").removeEventListener("click", onOk);
        $("inputModalCancel").removeEventListener("click", onCancel);
        inp.removeEventListener("keydown", onKey);
        modal.removeEventListener("click", onBackdrop);
        resolve(val);
      };
      const onOk = () => cleanup(inp.value);
      const onCancel = () => cleanup(null);
      const onBackdrop = (e) => { if (e.target === modal) onCancel(); };
      const onKey = (e) => {
        if (e.key === "Enter") { e.preventDefault(); onOk(); }
        if (e.key === "Escape") { e.preventDefault(); onCancel(); }
      };
      activeInputCancel = onCancel;
      $("inputModalOk").addEventListener("click", onOk);
      $("inputModalCancel").addEventListener("click", onCancel);
      inp.addEventListener("keydown", onKey);
      modal.addEventListener("click", onBackdrop);
    });
  }

  function stripAtHandle(raw) {
    return String(raw || "")
      .replace(/(^|[\s|\-·(\[/—])@[^\s|)\]]+/g, "$1")
      .replace(/\(\s*\)|\[\s*\]/g, "")
      .replace(/\s{2,}/g, " ")
      .replace(/^[\s|\-·—/:,]+|[\s|\-·—/:,]+$/g, "")
      .trim();
  }

  const state = {
    lang: "fa",
    theme: "dark",
    appearance: "liquid_glass",
    os: "android",
    client: "phone",
    vault: [],
    activeKey: null,
    lantern: null,
    selectedLanternTags: new Set(),
    customNodes: [],
    pinnedEndpoints: [],
    randomSeed: 0,
    lastScanResults: [],
    settings: null,
    health: null,
    meta: null,
    mixOut: { text: "", ext: "yaml", validation: null },
    prevMixText: "",
    showDiff: false,
    masqueOut: { text: "", ext: "json", validation: null },
    profiles: [],
    customRules: [],
    latFilter: "all",
    lastLatencyResults: [],
    builderProto: "hysteria2",
    builderOutKey: "share_link",
    builderOut: null,
    cmdIdx: 0,
    nodeModalLink: "",
    mixReqSeq: 0,
    mixAbort: null,
    snapshots: [],
    subFmt: "auto",
    lanternSource: "all",
    mixLinks: [],
    masqueLinks: [],
    identities: [],
    resultCtx: null,
  };

  const I18N = {
    fa: {
      appSub: "مدیریت اتصال و تانل شبکه",
      navMixed: "ترکیب و مسیریابی",
      navMasque: "تانل MASQUE",
      navLantern: "شبکه Lantern",
      navBuilder: "ساخت کانفیگ UDP",
      navLatency: "تست شبکه و آی‌پی",
      navSettings: "تنظیمات",
      mixedTitle: "ترکیب و زنجیره‌سازی مسیرها",
      mixedDesc: "تنظیم هم‌زمان نودهای MASQUE، سرورهای Lantern و کانفیگ‌های شخصی همراه با مسیریابی و خروجی استاندارد",
      quickSetup: "راه‌اندازی سریع (کلید + Lantern)",
      generateMixed: "تولید خروجی",
      profilesLbl: "پروفایل:",
      profileSave: "ذخیره پروفایل",
      profileSub: "لینک ساب پروفایل",
      presetsLbl: "قالب‌های آماده:",
      presetIran: "شرایط فیلترینگ شدید",
      presetGoogleAg: "سرویس‌های گوگل",
      presetGaming: "تاخیر پایین (H3-L4)",
      presetMobile: "موبایل",
      presetPrivacy: "مسیر دوگانه (Multi-Hop)",
      topoDevice: "دستگاه",
      kpiMasque: "کلید فعال MASQUE",
      kpiLantern: "سرورهای Lantern",
      kpiCustom: "سرورهای شخصی",
      kpiPinned: "آی‌پی‌های پین‌شده",
      mixSources: "منابع سرور و زنجیره",
      incMasque: "استفاده از نودهای WARP MASQUE",
      incLantern: "استفاده از سرورهای Lantern",
      incCustom: "استفاده از نودهای شخصی",
      incAdBlock: "مسدودسازی تبلیغات",
      incBlockQuic: "بستن ترافیک QUIC (UDP 443)",
      exitPinTitle: "تثبیت آی‌پی خروجی برای سرویس‌های گوگل",
      exitEnabledLbl: "فعال‌سازی خروجی ثابت",
      exitAutoPick: "انتخاب سریع‌ترین خروجی",
      exitProbeBtn: "بررسی سرورهای خروجی",
      exitServerLbl: "سرور خروجی Lantern",
      exitCountryLbl: "کشور خروجی (مثلاً DE, US)",
      exitViaMasqueLbl: "عبور از MASQUE پیش از خروج",
      exitStrictLbl: "حالت سخت‌گیرانه (قطع در نبود خروجی)",
      exitCustomLbl: "دامنه‌های دلخواه (هر خط یک دامنه)",
      tunnelTuningTitle: "تنظیمات هسته، TUN، پورت‌ها و DNS",
      tunEnabledLbl: "فعال‌سازی رابط TUN در Clash",
      allowLanLbl: "دسترسی از شبکه محلی (Allow LAN)",
      strictExitDnsLbl: "حل DNS سرویس‌های گوگل از مسیر خروجی ثابت",
      rulesSimTitle: "قوانین مسیریابی و بررسی مسیر",
      simRun: "بررسی مسیر",
      simSuite: "تست سرویس‌های گوگل",
      diffToggle: "تغییرات",
      exportBundle: "ذخیره تمام فرمت‌ها…",
      builderTitle: "ساخت کانفیگ UDP (Hysteria2 / Hysteria v1 / TUIC v5)",
      builderDesc: "ساخت لینک اشتراک، Clash و sing-box برای پروتکل‌های مبتنی بر QUIC با پشتیبانی از Port Hopping",
      bBuild: "ساخت خروجی",
      bAddMixed: "افزودن به استخر سرورها",
      bImport: "بارگذاری",
      subTokenLbl: "توکن لینک اشتراک (اختیاری)",
      chainModeLbl: "ترتیب زنجیره (Multi-Hop)",
      chainM2L: "MASQUE → Lantern (ورود با MASQUE، خروج با Lantern)",
      chainL2M: "Lantern → MASQUE (ورود با Lantern، خروج با MASQUE)",
      chainBoth: "هر دو مسیر + استخر ترکیبی",
      chainNone: "بدون زنجیره (استفاده مستقیم از استخر)",
      routingModeLbl: "سیاست مسیریابی",
      routeBypass: "عبور مستقیم ترافیک داخلی",
      routeGlobal: "ارسال تمام ترافیک از پروکسی",
      outFormatLbl: "فرمت خروجی",
      mixSubCard: "لینک اشتراک و QR",
      mixSubHint: "این آدرس را در کلاینت خود اضافه کنید تا آخرین تغییرات را خودکار دریافت کند.",
      copy: "کپی",
      copyOut: "کپی خروجی",
      saveAs: "ذخیره فایل…",
      livePreview: "پیش‌نمایش خروجی",
      wrapToggle: "Wrap",
      masqueTitle: "کلیدها و کانفیگ WARP MASQUE",
      masqueDesc: "ثبت کلید از سرویس Cloudflare، ایمپورت فایل usque و ساخت کانفیگ برای کلاینت‌های دسکتاپ و موبایل",
      openJson: "باز کردن JSON…",
      importList: "ورود از لیست",
      genKey: "ساخت کلید جدید",
      keyIdle: "کلیدی انتخاب نشده است؛ یک کلید بسازید یا از لیست کلیدها انتخاب کنید.",
      vaultSelect: "کلیدهای ذخیره‌شده",
      pasteKey: "یا متن JSON کلید را اینجا وارد کنید",
      masqueSettings: "تنظیمات کلاینت و شبکه",
      rerollIps: "تغییر رندوم آی‌پی",
      clearPinned: "حذف پین‌ها",
      masqueOutput: "خروجی MASQUE",
      clientsDirTitle: "دریافت کلاینت‌های پیشنهادی (Windows / Android / iOS)",
      lanternTitle: "سرورهای شبکه Lantern",
      lanternDesc: "دریافت مستقیم سرورهای VLESS، Shadowsocks و Hysteria2 از شبکه Lantern با لینک اشتراک محلی",
      refresh: "به‌روزرسانی",
      fetchLantern: "دریافت سرورها",
      lanternSubTitle: "لینک اشتراک محلی Lantern",
      lanternSelectHint: "تیک کنار هر سرور حضور آن را در خروجی ترکیبی مشخص می‌کند:",
      selectAll: "انتخاب همه",
      selectNone: "لغو انتخاب",
      latencyTitle: "تست شبکه، اسکن آی‌پی و اشتراک‌ها",
      latencyDesc: "اسکن آی‌پی‌های کلودفلر با تایید واقعی TLS/QUIC، تست پینگ هم‌زمان و مدیریت لینک‌های شخصی",
      runTrace: "بررسی IP و Trace",
      runScan: "اسکن آی‌پی تمیز",
      runPing: "تست پینگ سرورها",
      traceTitle: "وضعیت شبکه و Cloudflare Trace",
      subEndpoints: "لینک‌های اشتراک محلی",
      customNodesTitle: "سرورهای شخصی و اشتراک خارجی",
      importSub: "دریافت ساب",
      addNodes: "افزودن سرور",
      pingResults: "نتایج تست پینگ و اسکن",
      pinTop3: "پین ۳ آی‌پی سریع‌تر به MASQUE",
      settingsTitle: "تنظیمات برنامه و رویدادها",
      settingsDesc: "پیکربندی پورت محلی، ظاهر رابط کاربری، بکاپ کامل و گزارش عملکرد",
      openDataDir: "باز کردن پوشه داده",
      backupExport: "دریافت بکاپ",
      backupImport: "بازیابی بکاپ",
      exportDiag: "خروجی گزارش فنی",
      saveSettings: "ذخیره تنظیمات",
      winSettings: "پیکربندی برنامه",
      themeLbl: "پوسته",
      langLbl: "زبان",
      portLbl: "پورت سرور محلی",
      autoRefreshLbl: "به‌روزرسانی خودکار Lantern (دقیقه، ۰=خاموش)",
      lanShareLbl: "اشتراک‌گذاری در شبکه محلی (LAN) برای موبایل",
      closeTrayLbl: "بستن پنجره برنامه را کامل ببندد (مخفی‌سازی فقط از Tray)",
      autostartLbl: "اجرای خودکار هنگام ورود به ویندوز",
      auditLogTitle: "تاریخچه رویدادها",
      clearLog: "پاک کردن",
      dropHint: "فایل JSON کلید، YAML یا لینک سرورها را اینجا رها کنید",
      ready: "آماده",
      copied: "کپی شد",
      coreVerify: "بررسی هسته",
      runDeepCheck: "بررسی وضعیت ISP و QUIC",
      deepCheckTitle: "وضعیت دسترسی شبکه (Google / CF QUIC)",
      exportCsv: "خروجی CSV",
      coreBinDirLbl: "مسیر فایل‌های هسته (mihomo / sing-box / xray)",
      detectCores: "شناسایی",
      cancel: "انصراف",
      confirm: "تایید",
      autoOptimize: "تنظیم خودکار شبکه",
      snapshotsTitle: "نسخه‌های ذخیره‌شده و بازگشت",
      navIdentities: "کاربران و اشتراک",
      verifySub: "تست لینک اشتراک",
      quickDl: "دانلود فایل",
      assignUser: "اختصاص به کاربر",
      compiledLinksTitle: "لینک‌های آماده کپی و دانلود",
      copyAllLinks: "کپی همه لینک‌ها",
      openResultBox: "نمایش پنجره دانلود",
      identitiesTitle: "مدیریت کاربران و لینک اشتراک اختصاصی",
      identitiesDesc: "تعریف کاربر مجزا با کلید اختصاصی و لینک اشتراک یکتا",
      createIdentityTitle: "افزودن کاربر جدید",
      idNameLbl: "نام کاربر",
      idNoteLbl: "توضیح (اختیاری)",
      idExpLbl: "مدت اعتبار (روز، ۰=نامحدود)",
      idNewKeyLbl: "ساخت کلید MASQUE اختصاصی برای این کاربر",
      idUseMixedLbl: "استفاده از تنظیمات فعلی مسیریابی",
      idCreateBtn: "ساخت کاربر و کامپایل",
      appearanceLbl: "سبک نمایش",
      psiphonTitle: "پل محلی Psiphon برای آی‌پی خروجی",
      psiphonEnabledLbl: "فعال‌سازی پل محلی Psiphon",
      psiphonUseExitLbl: "استفاده از Psiphon به عنوان خروجی",
      psiphonRegionLbl: "کشور خروجی Psiphon",
      psiphonDetect: "شناسایی Psiphon",
      psiphonProbe: "تست 204 و آی‌پی Psiphon",
      run204Suite: "تست 204 سرویس‌ها",
      runLeakAudit: "بررسی نشت آی‌پی",
      conn204Title: "تست اتصال واقعی 204 و تاخیر",
      run204Check: "اجرای تست 204",
      leakAuditTitle: "بررسی نشت آی‌پی در مسیر مستقیم و زنجیره",
      adblockProTitle: "مسدودساز تبلیغات و ردیاب‌ها",
      abTestBtn: "تست قوانین",
      abModeLbl: "سطح مسدودسازی",
      abSilentDropLbl: "حذف بی‌صدا (REJECT-DROP بدون خطای RST)",
      abAntiBypassLbl: "عبور از اسکریپت‌های ضد-ادبلاکر",
      abDnsNoErrorLbl: "پاسخ DNS خالی (NOERROR)",
      navGrpStudio: "مسیریابی",
      navGrpProto: "پروتکل و شبکه",
      navGrpSys: "سیستم",
      enableLanBtn: "فعال‌سازی اشتراک LAN",
      liveTunnelTest: "تست تانل زنده 204",
      navGrpVpn: "اتصال",
      navVpn: "اتصال",
      vpnTitle: "مرکز اتصال Echelon",
      vpnDesc: "اجرای مستقیم تانل روی MASQUE، Lantern، VLESS، Hysteria2، TUIC و Psiphon در حالت پروکسی سیستم، TUN یا پورت محلی",
      vpnQuickScan: "اسکن آی‌پی تمیز",
      vpnElevateBtn: "اجرا با دسترسی ادمین (TUN)",
      vpnConnectLbl: "اتصال",
      vpnDisconnectedBadge: "قطع است",
      vpnModeLbl: "حالت تونل ویندوز",
      vpnModeSys: "پروکسی سیستم",
      vpnModeTun: "حالت TUN (کل سیستم)",
      vpnModeLocal: "فقط پورت محلی",
      vpnRouteLbl: "مسیریابی زنده",
      vpnRouteRule: "هوشمند (Rule)",
      vpnRouteGlobal: "همه ترافیک (Global)",
      vpnRouteDirect: "مستقیم (Direct)",
      vpnPortLbl: "پورت محلی",
      vpnFailoverLbl: "جایگزینی خودکار در قطع اتصال",
      vpnTrafficChartLbl: "نمودار مصرف لحظه‌ای",
      vpnDownLbl: "سرعت دانلود / آپلود",
      vpnPingLbl: "تاخیر واقعی 204",
      vpnExitIpLbl: "آی‌پی خروجی و کشور",
      vpnUptimeLbl: "مدت اتصال و پورت",
      vpnServersTitle: "فهرست سرورها",
      vpnPingAllBtn: "تست پینگ همه",
      vpnChainTitle: "اتصال زنجیره‌ای (Multi-Hop)",
      vpnChainToggle: "فعال‌سازی زنجیره",
      vpnHop1Lbl: "سرور اول (ورود)",
      vpnHop2Lbl: "سرور خروج",
      vpnChainHint: "ترافیک ابتدا از سرور ورود عبور کرده و سپس به سرور خروج منتقل می‌شود.",
      vpnLogsTitle: "گزارش زنده هسته",
      vpnMiniIdle: "قطع است",
      vpnSyncBtn: "همگام‌سازی",
      vpnQuickAddBtn: "افزودن سرور",
      vpnRegAll: "همه مناطق",
      vpnRegArab: "خاورمیانه",
      vpnRegEu: "اروپا",
      vpnRegUs: "آمریکا",
      vpnRegAsia: "آسیا",
      vpnExitCountryLbl: "کشور خروجی ثابت",
      vpnHopMidLbl: "سرور میانی (Relay)",
      vpnConnsTitle: "اتصالات فعال",
      vpnConnsIdle: "پس از برقراری اتصال، فهرست نشست‌های فعال اینجا نمایش داده می‌شود.",
      cancelBtn: "انصراف",
      vpnQuickAddSubmit: "افزودن و همگام‌سازی",
      vpnChainApplyBtn: "اعمال زنجیره و اتصال مجدد",
      vpnChainSwapBtn: "جابجایی سرورها",
      vpnChainTestBtn: "تست پینگ زنجیره",
      vpnRegionDiscoverTitle: "جستجو و تایید سرورهای منطقه‌ای (تست زنده + GeoIP):",
      vpnDiscoverCountryBtn: "جستجوی سرورهای AE",
      vpnDiscoverArabBtn: "جستجو در کشورهای خلیج‌فارس",
      mDiscoverRegionBtn: "جستجوی زنده",
      uiScaleLbl: "بزرگ‌نمایی رابط کاربری (DPI)",
      exitAppTitle: "خروج کامل از برنامه",
      subMixOverview: "نمای کلی و اشتراک",
      subMixSni: "تنظیم SNI و ضد-DPI",
      subMixExit: "خروجی ثابت و ادبلاکر",
      subMixAdv: "قوانین، تونل و خروجی",
      subVpnOverview: "اتصال و سرورها",
      subVpnBypass: "زنجیره، دور زدن و کشورها",
      subVpnInspector: "اتصالات، لاگ و تنظیمات تونل",
      vpnTuningTitle: "پورت محلی و دسترسی شبکه",
      vpnTuningDesc: "پیکربندی شنودگر محلی HTTP/SOCKS5 و اشتراک اتصال در شبکه محلی",
      vpnRegionCardTitle: "کشف سرورهای منطقه‌ای و کشورها",
      subLatScanner: "اسکن آی‌پی و تست پینگ",
      subLatAudit: "بررسی نشت آی‌پی و 204",
      subLatCustom: "سرورهای شخصی و اشتراک",
      latReloadPingBtn: "↻ پینگ",
      latReloadScanBtn: "↻ اسکن IP",
      forensicsTitle: "تشخیص فیلترینگ و ممیزی ISP",
      forensicsDesc: "مقایسه هم‌زمان مسیر داخلی و بین‌المللی، بررسی QUIC/DoT/DNS/IPv6 و تولید گزارش آفلاین HTML با SHA-256",
      forensicsRedactLbl: "مخفی‌سازی IP",
      forensicsRunBtn: "اجرای ممیزی ISP",
      forensicsExportBtn: "خروجی HTML آفلاین",
      forensicsIdle: "برای دریافت کارت‌های تحلیل سه‌گانه (لینک محلی / داخلی / DPI) ممیزی ISP را اجرا کنید.",
      scanSniBtn: "بررسی SNI و پورت‌های باز",
      scanTotalLbl: "آی‌پی‌های بررسی‌شده",
      scanStage1Lbl: "پاسخ TLS/QUIC",
      scanCleanLbl: "آی‌پی‌های سالم نهایی",
      scanBestLbl: "بهترین آی‌پی و امتیاز",
      latEmptyHint: "برای شروع، یکی از گزینه‌های اسکن آی‌پی یا تست پینگ را اجرا کنید.",
      vpnPattngTitle: "دور زدن محدودیت MASQUE/H2 و اشتراک زنجیره‌ای",
      vpnIpv6ChkBtn: "بررسی IPv6",
      vpnApplyBypassBtn: "اعمال chatgpt.com + Firefox",
      vpnPattngHint: "در شبکه‌های بدون IPv6 یا دارای محدودیت روی SNI پیش‌فرض، استفاده از MASQUE H2 با اثرانگشت Firefox و SNIهای مجاز اتصال را برقرار می‌کند.",
      subChainBoxTitle: "مدیریت اشتراک‌های زنجیره‌ای با پروکسی ورود (MASQUE-H2 Entry)",
      subFreesocksPreset: "قالب آماده زنجیره (ورود با MASQUE-H2)",
      subNameLbl: "نام اشتراک",
      subUrlLbl: "آدرس ساب اصلی",
      subEntryLbl: "پروکسی ورود (Entry Proxy)",
      subSniLbl: "SNI پیش‌فرض ورود",
      subMirrorsLbl: "آدرس‌های Mirror (با کاما)",
      subAddBtn: "ذخیره و دریافت ساب",
      copyAether: "کپی لینک aether://",
      viaVpn: "دریافت از طریق VPN فعال",
      directProbeLbl: "تست مستقیم (عبور از پروکسی و VPN فعال)",
      harshModeLbl: "حالت اینترنت محدود (DoH و اسکن چندمرحله‌ای)",
      depthSimple: "ساده",
      depthGuided: "راهنما",
      depthExpert: "حرفه‌ای",
      wizTitle: "ساخت سریع بر اساس نیاز (Intent Studio)",
      wizSub: "بدون نیاز به دانش فنی، هدف و کشور دلخواه را انتخاب کنید تا بهترین پروتکل، ادبلاکر و ضد-DPI خودکار ساخته شود.",
      wizReset: "ریست",
      wizGoalGaming: "گیمینگ و پینگ پایین",
      wizGoalGamingSub: "مسیر سریع UDP/QUIC با کمترین جیتر",
      wizGoalAi: "هوش مصنوعی و برنامه‌نویسی",
      wizGoalAiSub: "آی‌پی ثابت و تمیز برای ابزارهای AI و Git",
      wizGoalStream: "استریم و دانلود پرسرعت",
      wizGoalStreamSub: "پهنای باند پایدار با اتصال موازی",
      wizGoalPrivacy: "حریم خصوصی و ادبلاکر",
      wizGoalPrivacySub: "مسدودسازی مخفی تبلیغات و ضدنشت DNS",
      wizGoalShare: "اشتراک روی موبایل",
      wizGoalShareSub: "آماده‌سازی لینک و QR برای گوشی",
      wizCountryLbl: "کشور خروجی:",
      wizAutoCc: "خودکار (سریع‌ترین)",
      wizAdblock: "ادبلاکر مخفی (Stealth)",
      wizDirectDom: "عبور مستقیم سایت‌های داخلی",
      wizWholeSys: "فعال‌سازی کل سیستم (TUN)",
      wizStealth: "سپر ضد-DPI هوشمند",
      wizSynthBtn: "ساخت تنظیمات بهینه",
      wizSynthConnBtn: "ساخت و اتصال فوری",
      latSimpleTitle: "بررسی یک‌کلیکی سلامت اینترنت",
      latSimpleSub: "بررسی سریع دسترسی، اختلال DNS/TLS و وضعیت اتصال بدون گزینه‌های پیچیده.",
      latQuickHealthBtn: "بررسی سلامت اتصال من",
      vpnEngineLbl: "هسته اجرای VPN",
      sniXrayFinalmaskLbl: "Xray v26 Native Finalmask",
      auditUseVpnBtn: "پورت VPN",
      mixFmtClash: "Clash / Mihomo YAML (کامل + گروه‌های هوشمند)",
      mixFmtHiddify: "Hiddify JSON (با MASQUE + Hysteria2)",
      mixFmtLinks: "Mixed Share Links (لینک‌های خام)",
      mixFmtLinksB64: "Base64 Subscription (ساب کامل + MahsaNG)",
      whiteSniPanelTitle: "SNI و پورت‌های سفید کلودفلر (فیلترنشده)",
      scanSniPortsBtnLbl: "اسکن SNI و پورت سفید (ISP)",
      wsniAutoRotate: "چرخش سفید",
      wsniIranWhite: "🇮🇷 سفید ایران",
      wsniOfficialMasque: "MASQUE رسمی",
      wportLbl: "پورت سفید:",
      wportWhiteBtn: "پورت‌های سفید (443/8443/4443)",
      wportAllBtn: "همه پورت‌ها",
      sniSpoofDesc: "جعل SNI، تکه‌تکه‌سازی پکت TLS Hello، نویز UDP و شبیه‌سازی اثرانگشت مرورگر در خروجی‌های Clash، sing-box و Xray",
      spoofEnabledLbl: "فعال‌سازی SNI Spoofing",
      spoofReplaceSniLbl: "جایگزینی اجباری SNI روی سرورها",
      spoofApplyMasqueLbl: "اعمال روی MASQUE",
      spoofApplyProxiesLbl: "اعمال روی سرورهای دیگر",
      sniPortScanTitle: "اسکن زنده SNIهای سفید و پورت‌های کلودفلر (TLS ServerHello + QUIC)",
      rescanSniPortsLbl: "↻ اسکن مجدد",
      applyBestWhiteLbl: "اعمال سریع‌ترین ترکیب سفید",
      testedPortsTitle: "پورت‌های تست‌شده (H2 TLS + H3 QUIC)",
      verifiedWhiteSnisTitle: "SNIهای سفید تاییدشده روی این اینترنت",
      regionQuickLbl: "انتخاب سریع کشور/منطقه:",
      regChipArab: "خاورمیانه/عربی",
      regChipQA: "🇶🇦 قطر",
      regChipOM: "🇴🇲 عمان",
      regChipAE: "🇦🇪 امارات",
      regChipSA: "🇸🇦 عربستان",
      regChipBH: "🇧🇭 بحرین",
      regChipKW: "🇰🇼 کویت",
      regChipTR: "🇹🇷 ترکیه",
      regChipEU: "🇪🇺 اروپا",
      regChipDE: "🇩🇪 آلمان",
      regChipNL: "🇳🇱 هلند",
      regChipGB: "🇬🇧 انگلیس",
      regChipCH: "🇨🇭 سوئیس",
      regChipUS: "🇺🇸 آمریکا",
      regChipCA: "🇨🇦 کانادا",
      regChipJP: "🇯🇵 ژاپن",
      regChipSG: "🇸🇬 سنگاپور",
      exitCandidatesReloadLbl: "↻ بررسی مجدد",
      abModeStealth: "Stealth (ضدشناسایی کامل سایت‌ها)",
      abModeBalanced: "⚖️ Balanced (متعادل)",
      abModeStrict: "🧱 Strict (مسدودسازی سخت‌گیرانه)",
      abProvidersLbl: "موتورها و لیست‌ها:",
      abIranAdsLbl: "تبلیغات فارسی/ایرانی",
      abWhitelistLbl: "Whitelist (عدم بلاک — هر خط یک دامنه)",
      abBlacklistLbl: "Blacklist (بلاک اضافه — هر خط یک دامنه)",
      abCustomListsLbl: "Custom HTTPS Blocklists (هر خط یک لینک)",
      lDlLinksLbl: "⬇️ لینک‌ها (.txt)",
      lSourceLbl: "منبع سرورها:",
      lSourceAllBtn: "همه منابع (Official + Worker)",
      lRenewAccountLbl: "چرخش اکانت",
      lPingLanternLbl: "تست پینگ",
      lCountryFilterLbl: "فیلتر سریع کشور Lantern:",
      lCountryAllBtn: "همه",
      themeDarkOpt: "Dark (تیره)",
      themeAmoledOpt: "AMOLED Black (مشکی مطلق)",
      themeLightOpt: "Light (روشن)",
      appearGlassOpt: "Liquid Glass (شیشه مایع macOS)",
      appearStaticOpt: "Static (ثابت و کلاسیک)",
      langFaOpt: "فارسی (RTL)",
      uiScaleAutoOpt: "Auto DPI (هوشمند)",
      sLanternSourceLbl: "منبع پیش‌فرض Lantern",
      sCustomLanternUrlLbl: "Custom Lantern Worker URL (اختیاری)",
      r7IntegrityTitle: "یکپارچگی امنیتی و خودآزمایی مهندسی R7 (Integrity & Self-Test)",
      r7IntegrityDesc: "بررسی زنجیرهٔ هش SHA-256 لاگ‌ها، سلامت DPAPI، آمار لحظه‌ای و اجرای ۱۰ آزمون زندهٔ هسته",
      runSelfTestLbl: "اجرای خودآزمایی R7",
      resultModalDefaultTitle: "سرورهای ساخته‌شده آماده استفاده",
      resultModalDlLbl: "⬇️ دانلود مستقیم فایل",
      resultModalSaveAsLbl: "ذخیره در مسیر دلخواه…",
      resultModalCopyLinksLbl: "کپی همه لینک‌ها",
      resultModalCopyOutLbl: "کپی متن کامل کانفیگ",
      resultModalAssignLbl: "👤 ارسال و کامپایل برای کاربر",
    },
    en: {
      appSub: "Network Tunnel & Routing Client",
      navMixed: "Routing & Chains",
      navMasque: "MASQUE Tunnel",
      navLantern: "Lantern Nodes",
      navBuilder: "UDP Configs",
      navLatency: "Network & IP Tests",
      navSettings: "Settings",
      mixedTitle: "Routing & Multi-Hop Configs",
      mixedDesc: "Combine WARP MASQUE keys, Lantern servers, and custom nodes with optional multi-hop chaining and config validation",
      quickSetup: "Quick Setup (Key + Lantern)",
      generateMixed: "Generate Config",
      profilesLbl: "Profile:",
      profileSave: "Save Profile",
      profileSub: "Copy Profile Sub",
      presetsLbl: "Presets:",
      presetIran: "Restricted Network",
      presetGoogleAg: "Google Services",
      presetGaming: "Low Latency (H3-L4)",
      presetMobile: "Mobile",
      presetPrivacy: "Multi-Hop Privacy",
      topoDevice: "Device",
      kpiMasque: "Active MASQUE Key",
      kpiLantern: "Lantern Nodes",
      kpiCustom: "Custom Nodes",
      kpiPinned: "Pinned IPs",
      mixSources: "Server Sources & Chaining",
      incMasque: "Include WARP MASQUE nodes",
      incLantern: "Include Lantern servers",
      incCustom: "Include custom nodes",
      incAdBlock: "Ad & Tracker Blocking",
      incBlockQuic: "Block QUIC (UDP 443)",
      exitPinTitle: "Pinned Exit IP for Google Services",
      exitEnabledLbl: "Enable Pinned Exit",
      exitAutoPick: "Select Fastest Exit",
      exitProbeBtn: "Test Exit Servers",
      exitServerLbl: "Lantern Exit Server",
      exitCountryLbl: "Exit Country (e.g. DE, US)",
      exitViaMasqueLbl: "Route via MASQUE before Exit",
      exitStrictLbl: "Strict Mode (Fail-Closed)",
      exitCustomLbl: "Custom Domains (one per line)",
      tunnelTuningTitle: "Core, TUN, Ports & DNS Settings",
      tunEnabledLbl: "Enable Clash TUN",
      allowLanLbl: "Allow LAN",
      strictExitDnsLbl: "Resolve Google DNS through Pinned Exit",
      rulesSimTitle: "Routing Rules & Path Check",
      simRun: "Check Route",
      simSuite: "Test Google Routes",
      diffToggle: "Diff",
      exportBundle: "Export All Formats…",
      builderTitle: "UDP Config Builder (Hysteria2 / Hysteria v1 / TUIC v5)",
      builderDesc: "Generate Hysteria2, Hysteria v1, and TUIC v5 configs across Share URI, Clash, and sing-box formats",
      bBuild: "Generate Output",
      bAddMixed: "Add to Server Pool",
      bImport: "Load",
      subTokenLbl: "Subscription Token (optional)",
      chainModeLbl: "Chain Order (Multi-Hop)",
      chainM2L: "MASQUE → Lantern (Entry MASQUE, Exit Lantern)",
      chainL2M: "Lantern → MASQUE (Entry Lantern, Exit MASQUE)",
      chainBoth: "Both Chains + Combined Pool",
      chainNone: "No Chaining (Direct Pool)",
      routingModeLbl: "Routing Policy",
      routeBypass: "Bypass Local/Domestic Traffic",
      routeGlobal: "Route All Traffic via Proxy",
      outFormatLbl: "Output Format",
      mixSubCard: "Subscription Link & QR",
      mixSubHint: "Import this URL into your client to pull updated configurations automatically.",
      copy: "Copy",
      copyOut: "Copy Output",
      saveAs: "Save File…",
      livePreview: "Output Preview",
      wrapToggle: "Wrap",
      masqueTitle: "WARP MASQUE Keys & Configs",
      masqueDesc: "Register Cloudflare WARP keys, import usque JSON files, and export client configurations",
      openJson: "Open JSON…",
      importList: "Import from List",
      genKey: "Register New Key",
      keyIdle: "No key selected. Register a new key or pick one from Saved Keys.",
      vaultSelect: "Saved Keys",
      pasteKey: "Or paste key JSON here",
      masqueSettings: "Client & Network Options",
      rerollIps: "Randomize Endpoints",
      clearPinned: "Clear Pinned",
      masqueOutput: "MASQUE Output",
      clientsDirTitle: "Client Downloads (Windows / Android / iOS)",
      lanternTitle: "Lantern Network Nodes",
      lanternDesc: "Fetch VLESS, Shadowsocks, and Hysteria2 nodes from Lantern with local subscription endpoints",
      refresh: "Refresh",
      fetchLantern: "Fetch Nodes",
      lanternSubTitle: "Local Lantern Subscription URL",
      lanternSelectHint: "Checked servers are included in the combined output:",
      selectAll: "Select All",
      selectNone: "Clear",
      latencyTitle: "Network Tests, IP Scanner & Subscriptions",
      latencyDesc: "Scan Cloudflare IPs via TLS/QUIC handshakes, run concurrent server latency tests, and manage custom nodes",
      runTrace: "Check IP & Trace",
      runScan: "Scan Clean IPs",
      runPing: "Run Ping Test",
      traceTitle: "Connection & Cloudflare Trace",
      subEndpoints: "Local Subscription URLs",
      customNodesTitle: "Custom Nodes & External Subscriptions",
      importSub: "Import Sub",
      addNodes: "Add Nodes",
      pingResults: "Ping & Scanner Results",
      pinTop3: "Pin Top 3 IPs to MASQUE",
      settingsTitle: "Settings & Logs",
      settingsDesc: "Configure local server port, UI appearance, backups, and diagnostics",
      openDataDir: "Open Data Folder",
      backupExport: "Export Backup",
      backupImport: "Restore Backup",
      exportDiag: "Export Diagnostics",
      saveSettings: "Save Settings",
      winSettings: "Application Settings",
      themeLbl: "Theme",
      langLbl: "Language",
      portLbl: "Local Server Port",
      autoRefreshLbl: "Auto-Refresh Lantern (mins, 0=off)",
      lanShareLbl: "Share on LAN for mobile clients",
      closeTrayLbl: "Close button exits app completely (hide only via Tray)",
      autostartLbl: "Launch automatically with Windows",
      auditLogTitle: "Event Log",
      clearLog: "Clear",
      dropHint: "Drop a key JSON file, Clash YAML, or proxy links file here",
      ready: "Ready",
      copied: "Copied",
      coreVerify: "Verify Core",
      runDeepCheck: "Check ISP & QUIC",
      deepCheckTitle: "Network Reachability (Google / CF QUIC)",
      exportCsv: "Export CSV",
      coreBinDirLbl: "Core Binaries Folder (mihomo / sing-box / xray)",
      detectCores: "Detect",
      cancel: "Cancel",
      confirm: "Confirm",
      autoOptimize: "Auto-Tune Network",
      snapshotsTitle: "Saved Snapshots & Rollback",
      navIdentities: "Users & Profiles",
      verifySub: "Verify Subscription",
      quickDl: "Download File",
      assignUser: "Assign to User",
      compiledLinksTitle: "Generated Server Links",
      copyAllLinks: "Copy All Links",
      openResultBox: "Open Download Dialog",
      identitiesTitle: "Users & Per-User Subscriptions",
      identitiesDesc: "Create separate user profiles with optional dedicated MASQUE keys and subscription URLs",
      createIdentityTitle: "Add New User",
      idNameLbl: "User Name",
      idNoteLbl: "Note (optional)",
      idExpLbl: "Expiry (days, 0=unlimited)",
      idNewKeyLbl: "Generate dedicated WARP MASQUE key for this user",
      idUseMixedLbl: "Use current routing settings",
      idCreateBtn: "Create & Compile",
      appearanceLbl: "Appearance",
      psiphonTitle: "Psiphon Local Bridge",
      psiphonEnabledLbl: "Enable Local Psiphon Bridge",
      psiphonUseExitLbl: "Use Psiphon as Exit IP",
      psiphonRegionLbl: "Psiphon Exit Region",
      psiphonDetect: "Detect Psiphon",
      psiphonProbe: "Test Psiphon 204 & IP",
      run204Suite: "Run 204 Suite",
      runLeakAudit: "Check IP Leaks",
      conn204Title: "HTTP 204 & Real-Delay Check",
      run204Check: "Run 204 Check",
      leakAuditTitle: "Multi-Hop IP Leak Check",
      adblockProTitle: "Ad & Tracker Blocking",
      abTestBtn: "Test Rules",
      abModeLbl: "Blocking Level",
      abSilentDropLbl: "Silent Drop (REJECT-DROP / No RST)",
      abAntiBypassLbl: "Bypass Anti-AdBlock Checks",
      abDnsNoErrorLbl: "Empty DNS Response (NOERROR)",
      navGrpStudio: "Routing",
      navGrpProto: "Protocols",
      navGrpSys: "System",
      enableLanBtn: "Enable LAN Sharing",
      liveTunnelTest: "Live Tunnel 204",
      navGrpVpn: "Connection",
      navVpn: "Connection",
      vpnTitle: "Echelon Connection",
      vpnDesc: "Run MASQUE, Lantern, VLESS, Hysteria2, TUIC, and Psiphon over System Proxy, TUN, or local port",
      vpnQuickScan: "Scan Clean IPs",
      vpnElevateBtn: "Relaunch as Admin (TUN)",
      vpnConnectLbl: "Connect",
      vpnDisconnectedBadge: "Disconnected",
      vpnModeLbl: "Tunnel Mode",
      vpnModeSys: "System Proxy",
      vpnModeTun: "TUN Mode (System-Wide)",
      vpnModeLocal: "Local Port Only",
      vpnRouteLbl: "Routing Mode",
      vpnRouteRule: "Rule",
      vpnRouteGlobal: "Global",
      vpnRouteDirect: "Direct",
      vpnPortLbl: "Local Port",
      vpnFailoverLbl: "Auto-Failover Watchdog",
      vpnTrafficChartLbl: "Live Throughput",
      vpnDownLbl: "Download / Upload",
      vpnPingLbl: "HTTP 204 Latency",
      vpnExitIpLbl: "Exit IP & Country",
      vpnUptimeLbl: "Uptime & Port",
      vpnServersTitle: "Servers",
      vpnPingAllBtn: "Ping All",
      vpnChainTitle: "Multi-Hop Chain",
      vpnChainToggle: "Enable Chain",
      vpnHop1Lbl: "Entry Server (Hop 1)",
      vpnHop2Lbl: "Exit Server",
      vpnChainHint: "Traffic routes through the Entry server before exiting via the Exit server.",
      vpnLogsTitle: "Core Logs",
      vpnMiniIdle: "Disconnected",
      vpnSyncBtn: "Sync Pool",
      vpnQuickAddBtn: "Add Server",
      vpnRegAll: "All Regions",
      vpnRegArab: "Middle East",
      vpnRegEu: "Europe",
      vpnRegUs: "Americas",
      vpnRegAsia: "Asia-Pacific",
      vpnExitCountryLbl: "Pinned Exit Country",
      vpnHopMidLbl: "Relay Server (Hop 2)",
      vpnConnsTitle: "Active Connections",
      vpnConnsIdle: "Active connections will appear here once the tunnel is running.",
      cancelBtn: "Cancel",
      vpnQuickAddSubmit: "Add & Sync",
      vpnChainApplyBtn: "Apply Chain & Reconnect",
      vpnChainSwapBtn: "Swap Hops",
      vpnChainTestBtn: "Test Chain",
      vpnRegionDiscoverTitle: "Live Regional Discovery (TCP/QUIC Probe + GeoIP):",
      vpnDiscoverCountryBtn: "Discover AE Servers",
      vpnDiscoverArabBtn: "Scan Gulf / MENA",
      mDiscoverRegionBtn: "Discover Live",
      uiScaleLbl: "UI Scale (DPI)",
      exitAppTitle: "Quit Application",
      subMixOverview: "Overview & Share",
      subMixSni: "SNI & Anti-DPI",
      subMixExit: "Exit Pin & AdBlock",
      subMixAdv: "Rules, Tunnel & Output",
      subVpnOverview: "Connect & Servers",
      subVpnBypass: "Chains, Bypass & Regions",
      subVpnInspector: "Connections, Logs & Tuning",
      vpnTuningTitle: "Local Listener & LAN Sharing",
      vpnTuningDesc: "Configure the loopback HTTP/SOCKS5 port and local network access",
      vpnRegionCardTitle: "Regional Discovery & Countries",
      subLatScanner: "IP Scan & Ping",
      subLatAudit: "IP Leak & 204 Check",
      subLatCustom: "Custom Nodes & Subs",
      latReloadPingBtn: "↻ Ping",
      latReloadScanBtn: "↻ Scan IPs",
      forensicsTitle: "ISP Censorship Forensics & Offline Report",
      forensicsDesc: "Compare domestic vs. international latency, audit QUIC/DoT/DNS/IPv6, and export a SHA-256 offline HTML report",
      forensicsRedactLbl: "Redact IP",
      forensicsRunBtn: "Run ISP Forensics Audit",
      forensicsExportBtn: "Export Offline HTML Report",
      forensicsIdle: "Run the ISP Forensics Audit to generate 3-way fault attribution cards (Local Link / Domestic / DPI).",
      scanSniBtn: "Scan Open SNIs & Ports",
      scanTotalLbl: "IPs Scanned",
      scanStage1Lbl: "TLS/QUIC Handshake OK",
      scanCleanLbl: "Verified Clean IPs",
      scanBestLbl: "Best IP & Score",
      latEmptyHint: "Run IP Scan or Ping Test to measure server reachability.",
      vpnPattngTitle: "MASQUE/H2 Stealth Bypass & Upstream Chain",
      vpnIpv6ChkBtn: "Check IPv6",
      vpnApplyBypassBtn: "Apply chatgpt.com + Firefox",
      vpnPattngHint: "On IPv4-only networks or when default MASQUE SNIs are blocked, MASQUE H2 with Firefox uTLS and whitelisted SNIs restores connectivity.",
      subChainBoxTitle: "Chained Upstream Subscriptions (MASQUE-H2 Entry)",
      subFreesocksPreset: "Chained Upstream Preset (MASQUE-H2 Entry)",
      subNameLbl: "Subscription Name",
      subUrlLbl: "Primary Sub URL",
      subEntryLbl: "Entry Proxy",
      subSniLbl: "Preferred Entry SNI",
      subMirrorsLbl: "Mirror URLs (comma-separated)",
      subAddBtn: "Save & Update Sub",
      copyAether: "Copy aether://",
      viaVpn: "Fetch via Active VPN",
      directProbeLbl: "Direct Test (Bypass System Proxy & VPN)",
      harshModeLbl: "Restricted Network Mode (DoH & Multi-Pass)",
      depthSimple: "Simple",
      depthGuided: "Guided",
      depthExpert: "Expert",
      wizTitle: "Goal-Based Composer (Intent Studio)",
      wizSub: "Pick your goal and desired country—no protocol expertise needed—and Echelon synthesizes optimal stealth routing, ad-blocking, and configs.",
      wizReset: "Reset",
      wizGoalGaming: "Gaming & Low Ping",
      wizGoalGamingSub: "Fast UDP/QUIC path with minimal jitter",
      wizGoalAi: "AI & Dev Tools",
      wizGoalAiSub: "Clean, stable exit IP for AI & Git",
      wizGoalStream: "Streaming & Downloads",
      wizGoalStreamSub: "Sustained throughput with parallel sockets",
      wizGoalPrivacy: "Privacy & AdBlock",
      wizGoalPrivacySub: "Stealth ad filtering & DNS leak shield",
      wizGoalShare: "Share to Phone",
      wizGoalShareSub: "Ready-to-scan links & QR bundles",
      wizCountryLbl: "Exit Country:",
      wizAutoCc: "Auto (Fastest)",
      wizAdblock: "Stealth AdBlock",
      wizDirectDom: "Bypass Domestic Sites",
      wizWholeSys: "Whole-System TUN Mode",
      wizStealth: "Smart Anti-DPI Shield",
      wizSynthBtn: "Synthesize Optimal Setup",
      wizSynthConnBtn: "Synthesize & Connect",
      latSimpleTitle: "One-Click Connection Health Check",
      latSimpleSub: "Fast check for reachability, DNS/TLS interference, and tunnel readiness without technical knobs.",
      latQuickHealthBtn: "Check My Connection Health",
      vpnEngineLbl: "VPN Core Engine",
      sniXrayFinalmaskLbl: "Xray v26 Native Finalmask",
      auditUseVpnBtn: "VPN Port",
      mixFmtClash: "Clash / Mihomo YAML (Full + Smart Groups)",
      mixFmtHiddify: "Hiddify JSON (MASQUE + Hysteria2)",
      mixFmtLinks: "Mixed Share Links (Raw URIs)",
      mixFmtLinksB64: "Base64 Subscription (Full + MahsaNG)",
      whiteSniPanelTitle: "Cloudflare White SNIs & Ports (Unfiltered)",
      scanSniPortsBtnLbl: "Scan White SNIs & Ports (ISP)",
      wsniAutoRotate: "White Rotate",
      wsniIranWhite: "White List (Regional)",
      wsniOfficialMasque: "Official MASQUE",
      wportLbl: "White Port:",
      wportWhiteBtn: "White Ports (443/8443/4443)",
      wportAllBtn: "All Ports",
      sniSpoofDesc: "SNI spoofing, TLS ClientHello fragmentation, UDP noise padding, and uTLS browser fingerprint emulation for Clash, sing-box, and Xray outputs",
      spoofEnabledLbl: "Enable SNI Spoofing",
      spoofReplaceSniLbl: "Force-replace server SNI",
      spoofApplyMasqueLbl: "Apply to MASQUE",
      spoofApplyProxiesLbl: "Apply to Other Servers",
      sniPortScanTitle: "Live Cloudflare White-SNI & Port Scanner (TLS ServerHello + QUIC)",
      rescanSniPortsLbl: "↻ Rescan",
      applyBestWhiteLbl: "Apply Fastest White Combo",
      testedPortsTitle: "Tested Ports (H2 TLS + H3 QUIC)",
      verifiedWhiteSnisTitle: "Verified White SNIs on This Network",
      regionQuickLbl: "Quick Region / Country:",
      regChipArab: "Middle East / Gulf",
      regChipQA: "🇶🇦 Qatar",
      regChipOM: "🇴🇲 Oman",
      regChipAE: "🇦🇪 UAE",
      regChipSA: "🇸🇦 Saudi Arabia",
      regChipBH: "🇧🇭 Bahrain",
      regChipKW: "🇰🇼 Kuwait",
      regChipTR: "🇹🇷 Turkey",
      regChipEU: "🇪🇺 Europe",
      regChipDE: "🇩🇪 Germany",
      regChipNL: "🇳🇱 Netherlands",
      regChipGB: "🇬🇧 UK",
      regChipCH: "🇨🇭 Switzerland",
      regChipUS: "🇺🇸 USA",
      regChipCA: "🇨🇦 Canada",
      regChipJP: "🇯🇵 Japan",
      regChipSG: "🇸🇬 Singapore",
      exitCandidatesReloadLbl: "↻ Recheck",
      abModeStealth: "Stealth (Anti-Detection)",
      abModeBalanced: "⚖️ Balanced",
      abModeStrict: "🧱 Strict Blocking",
      abProvidersLbl: "Filter Engines & Lists:",
      abIranAdsLbl: "Regional / Persian Ads",
      abWhitelistLbl: "Whitelist (Never Block — one domain per line)",
      abBlacklistLbl: "Blacklist (Extra Block — one domain per line)",
      abCustomListsLbl: "Custom HTTPS Blocklists (one URL per line)",
      lDlLinksLbl: "⬇️ Links (.txt)",
      lSourceLbl: "Server Source:",
      lSourceAllBtn: "All Sources (Official + Worker)",
      lRenewAccountLbl: "Rotate Identity",
      lPingLanternLbl: "Ping Test",
      lCountryFilterLbl: "Quick Country Filter:",
      lCountryAllBtn: "All",
      themeDarkOpt: "Dark",
      themeAmoledOpt: "AMOLED Black",
      themeLightOpt: "Light",
      appearGlassOpt: "Liquid Glass",
      appearStaticOpt: "Static (Classic)",
      langFaOpt: "Persian (RTL)",
      uiScaleAutoOpt: "Auto DPI",
      sLanternSourceLbl: "Default Lantern Source",
      sCustomLanternUrlLbl: "Custom Lantern Worker URL (optional)",
      r7IntegrityTitle: "R7 Security Integrity & Self-Test",
      r7IntegrityDesc: "Verify SHA-256 log hash-chain, DPAPI health, live metrics, and run 10 core self-tests",
      runSelfTestLbl: "Run R7 Self-Test",
      resultModalDefaultTitle: "Generated Servers Ready",
      resultModalDlLbl: "⬇️ Download File",
      resultModalSaveAsLbl: "Save As…",
      resultModalCopyLinksLbl: "Copy All Links",
      resultModalCopyOutLbl: "Copy Full Config",
      resultModalAssignLbl: "👤 Assign & Compile for User",
    },
  };

  const OS_CLIENTS = {
    windows: [
      ["pc", "v2rayN | Throne | OneXray", "One JSON config with all selected nodes for v2rayN / Throne / OneXray."],
      ["hiddify", "Hiddify", "sing-box JSON with MASQUE outbounds for Hiddify v5.5.5+."],
      ["clash", "Clash / Mihomo", "Full Mihomo YAML with DNS, MRS rules, and proxy groups."],
      ["aether", "Aether / H2-Stealth", "H2-Stealth aether:// MASQUE-H2 share links."],
    ],
    android: [
      ["phone", "v2rayNG | Happ", "JSON array of full configs with DNS and routing for v2rayNG / Happ."],
      ["mahsa", "MahsaNG", "MahsaNG masque:// links or JSON configs."],
      ["aether", "Aether / H2-Stealth", "H2-Stealth aether:// MASQUE-H2 share links."],
      ["hiddify", "Hiddify", "sing-box JSON for Hiddify Android."],
      ["clash", "Clash | WhiteVPN", "Full Mihomo YAML for Clash Meta / FlClash."],
    ],
    ios: [
      ["streisand", "Streisand", "JSON array of full configs for Streisand."],
      ["rocket", "Shadowrocket", "One masque:// link per line for Shadowrocket."],
      ["hiddify", "Hiddify", "sing-box JSON for Hiddify iOS."],
      ["clash", "Clash / Stash", "Full Mihomo YAML for Stash."],
    ],
  };

  const CLIENT_DOWNLOADS = [
    ["v2rayN (Win)", "https://github.com/2dust/v2rayN"],
    ["Throne (Win)", "https://github.com/throneproj/Throne"],
    ["Clash Verge Rev (Win)", "https://github.com/clash-verge-rev/clash-verge-rev"],
    ["Hiddify (All)", "https://github.com/hiddify/hiddify-app"],
    ["v2rayNG (Android)", "https://github.com/2dust/v2rayNG"],
    ["MahsaNG (Android)", "https://github.com/GFW-knocker/MahsaNG"],
    ["FlClash (Android)", "https://github.com/chen08209/FlClash"],
    ["Streisand (iOS)", "https://apps.apple.com/app/streisand/id6450534064"],
    ["Shadowrocket (iOS)", "https://apps.apple.com/app/shadowrocket/id932747118"],
  ];

  function t(k) {
    return (I18N[state.lang] && I18N[state.lang][k]) || I18N.en[k] || k;
  }

  function safeAsync(fn) {
    return async (...args) => {
      try {
        return await fn(...args);
      } catch (e) {
        toast((e && e.message) ? e.message : String(e), true);
      }
    };
  }

  window.addEventListener("unhandledrejection", (e) => {
    if (e && e.reason) {
      toast((e.reason && e.reason.message) ? e.reason.message : String(e.reason), true);
    }
  });

  function toast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.style.borderColor = isErr ? "var(--err)" : "var(--accent)";
    el.hidden = false;
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.hidden = true; }, 2600);
  }

  function setStatus(kind, text) {
    const pill = $("globalStatus");
    pill.querySelector(".dot").className = "dot " + kind;
    $("globalStatusText").textContent = text;
  }

  const ECHELON_CSRF = document.querySelector('meta[name="echelon-csrf"]')?.getAttribute("content") || "";

  async function api(path, opts = {}) {
    const mergedHeaders = {
      "Content-Type": "application/json",
      ...(ECHELON_CSRF ? { "X-Echelon-Token": ECHELON_CSRF } : {}),
      ...(opts.headers || {}),
    };
    const res = await fetch(path, {
      ...opts,
      headers: mergedHeaders,
    });
    const data = await res.json();
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  async function copyText(text) {
    if (!text) return;
    try {
      await api("/api/native/copy", { method: "POST", body: JSON.stringify({ text }) });
      toast(t("copied"));
    } catch (_) {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(text);
        toast(t("copied"));
      }
    }
  }

  function instantDownload(filename, content) {
    if (!content) return;
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "config.txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast("Downloaded: " + (filename || "config.txt"));
  }

  async function saveNative(filename, content) {
    if (!content) return;
    try {
      const res = await api("/api/native/save-file", {
        method: "POST",
        body: JSON.stringify({ filename, content }),
      });
      if (res.cancelled) return;
      if (res.path) toast("Saved: " + res.path);
    } catch (_) {
      instantDownload(filename, content);
    }
  }

  function applyLang(lang) {
    state.lang = lang;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    $("langToggleBtn").textContent = lang === "fa" ? "EN" : "FA";
    if ($("sLang")) $("sLang").value = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    if (typeof updateLanReachBar === "function") updateLanReachBar();
    if (typeof updateSubUrls === "function") updateSubUrls();
    if (typeof renderLanternCards === "function") renderLanternCards();
    if (typeof renderIdentities === "function") renderIdentities();
    if (typeof vpnState !== "undefined") {
      vpnState.lastServerSig = "";
      if (typeof renderVpnServers === "function") renderVpnServers();
      if (vpnState.status) applyVpnStatus(vpnState.status);
    }
    if (state.mixLinks && state.mixLinks.length && typeof renderServerLinksBox === "function") {
      renderServerLinksBox($("mixServerLinksList"), state.mixLinks);
    }
    requestAnimationFrame(() => document.querySelectorAll(".sub-nav, .seg-tabs, .depth-switcher").forEach((c) => {
      if (typeof updatePillGlide === "function") updatePillGlide(c);
    }));
  }

  let lgEngineState = null;
  let spatial3dState = null;

  function initSpatial3dCanvas() {
    const canvas = $("spatial3dCanvas");
    if (!canvas || spatial3dState) return spatial3dState;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;

    const nodes = Array.from({ length: 46 }, () => ({
      x: (Math.random() - 0.5) * 1400,
      y: (Math.random() - 0.5) * 900,
      z: (Math.random() - 0.5) * 900,
      r: 1.4 + Math.random() * 2.1,
    }));
    let rotY = 0;
    let rotX = 0.08;
    let px = 0;
    let py = 0;
    let raf = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(1, Math.floor(window.innerWidth * dpr));
      canvas.height = Math.max(1, Math.floor(window.innerHeight * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener("resize", resize, { passive: true });
    document.addEventListener("pointermove", (e) => {
      px = (e.clientX / Math.max(1, window.innerWidth) - 0.5) * 0.28;
      py = (e.clientY / Math.max(1, window.innerHeight) - 0.5) * 0.22;
    }, { passive: true });

    const draw = () => {
      raf = 0;
      if (state.appearance !== "liquid_glass" || document.hidden) return;
      if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

      const w = window.innerWidth;
      const h = window.innerHeight;
      ctx.clearRect(0, 0, w, h);

      rotY += 0.0018;
      const ry = rotY + px;
      const rx = rotX - py;
      const cosY = Math.cos(ry), sinY = Math.sin(ry);
      const cosX = Math.cos(rx), sinX = Math.sin(rx);
      const fov = 720;
      const isLight = document.documentElement.getAttribute("data-theme") === "light";
      const nodeRgb = isLight ? "37, 99, 235" : "96, 165, 250";
      const edgeRgb = isLight ? "79, 70, 229" : "139, 92, 246";

      const proj = new Array(nodes.length);
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        const x1 = n.x * cosY - n.z * sinY;
        const z1 = n.z * cosY + n.x * sinY;
        const y2 = n.y * cosX - z1 * sinX;
        const z2 = z1 * cosX + n.y * sinX + 520;
        const scale = fov / Math.max(120, fov + z2);
        proj[i] = {
          sx: w * 0.5 + x1 * scale,
          sy: h * 0.5 + y2 * scale,
          scale,
          alpha: Math.max(0.12, Math.min(0.85, scale * 0.78)),
          r: n.r * scale,
        };
      }

      ctx.lineWidth = 0.85;
      for (let i = 0; i < proj.length; i++) {
        const a = proj[i];
        for (let j = i + 1; j < proj.length; j++) {
          const b = proj[j];
          const d2 = (a.sx - b.sx) ** 2 + (a.sy - b.sy) ** 2;
          if (d2 < 24000) {
            const op = (1 - d2 / 24000) * 0.20;
            ctx.strokeStyle = `rgba(${edgeRgb}, ${op.toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(a.sx, a.sy);
            ctx.lineTo(b.sx, b.sy);
            ctx.stroke();
          }
        }
      }

      for (let i = 0; i < proj.length; i++) {
        const p = proj[i];
        ctx.fillStyle = `rgba(${nodeRgb}, ${p.alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, Math.max(1, p.r), 0, Math.PI * 2);
        ctx.fill();
      }
      raf = requestAnimationFrame(draw);
    };

    const start = () => {
      if (!raf && state.appearance === "liquid_glass" && !document.hidden) {
        raf = requestAnimationFrame(draw);
      }
    };
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) start();
    });
    start();

    spatial3dState = {
      start,
      stop() {
        if (raf) { cancelAnimationFrame(raf); raf = 0; }
        ctx.clearRect(0, 0, window.innerWidth, window.innerHeight);
      },
    };
    return spatial3dState;
  }

  function buildConvexLensDataUrl() {
    const size = 256;
    const c = document.createElement("canvas");
    c.width = size;
    c.height = size;
    const ctx = c.getContext("2d");
    if (!ctx) return "";
    const img = ctx.createImageData(size, size);
    const d = img.data;
    const half = size / 2;
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const dx = (x - half + 0.5) / half;
        const dy = (y - half + 0.5) / half;
        const r = Math.hypot(dx, dy);
        let nx = 0;
        let ny = 0;
        if (r > 0.001 && r < 1.0) {
          // Smooth optical convex rim + subtle central magnification curve
          const rim = Math.pow(r, 2.2) * (1.0 - r * 0.15);
          nx = (dx / r) * rim;
          ny = (dy / r) * rim;
        }
        const idx = (y * size + x) * 4;
        d[idx] = Math.max(0, Math.min(255, Math.round(128 + nx * 127)));
        d[idx + 1] = Math.max(0, Math.min(255, Math.round(128 + ny * 127)));
        d[idx + 2] = 128;
        d[idx + 3] = 255;
      }
    }
    ctx.putImageData(img, 0, 0);
    return c.toDataURL("image/png");
  }

  function initLiquidGlassEngine() {
    if (lgEngineState) return lgEngineState;
    const lens = $("lgCursorLens");
    const pillMapImg = $("lgPillMapImg") || $("lgLensMapImg");
    const panelMapImg = $("lgPanelMapImg");
    if (!lens) return null;
    const url = buildConvexLensDataUrl();
    if (url) {
      [pillMapImg, panelMapImg].forEach((img) => {
        if (!img) return;
        img.setAttribute("href", url);
        img.setAttributeNS("http://www.w3.org/1999/xlink", "xlink:href", url);
      });
    }

    const SELECTOR = ".nav-btn, .btn, .chip-btn, .seg-tabs button, .icon-btn, .cmd-item, .sum-hdr, .vpn-orb, .vpn-srv-chip";
    const WAVE_SELECTOR = ".nav-btn, .ico3d, .icon-btn, .chip-btn, .btn";
    const SPEC_CARDS = ".card, .kpi-card, .identity-card, .srv-card, .topology-hero, .sni-scan-card";
    const TILT_CARDS = ".kpi-card, .topology-hero, .identity-card, .srv-card, .sni-scan-card";
    const cur = { x: -200, y: -200, w: 34, h: 34, r: 17 };
    const tgt = { x: -200, y: -200, w: 34, h: 34, r: 17 };
    let rafId = 0;
    let dockedEl = null;
    let pointerX = -200;
    let pointerY = -200;
    let lastPX = -200;
    let lastPY = -200;
    let rimAngle = 0;
    let pointerDirty = false;
    let lastTargetEl = null;

    const clearMag = () => {
      if (dockedEl) {
        dockedEl.classList.remove("lg-magnified", "lg-pressed");
        dockedEl = null;
      }
    };

    const resetWave = () => {
      document.querySelectorAll(WAVE_SELECTOR).forEach((el) => {
        el.classList.remove("lg-near");
        el.style.removeProperty("--lg-scale");
        el.style.removeProperty("--lg-rx");
        el.style.removeProperty("--lg-ry");
        el.style.removeProperty("--lg-tz");
        el.style.removeProperty("--mx");
        el.style.removeProperty("--my");
      });
    };

    const updateProximityWave = () => {
      const radius = 155;
      document.querySelectorAll(WAVE_SELECTOR).forEach((el) => {
        if (el.offsetParent === null) return;
        const rc = el.getBoundingClientRect();
        if (rc.width < 8 || rc.height < 8) return;
        const cx = rc.left + rc.width / 2;
        const cy = rc.top + rc.height / 2;
        const dx = pointerX - cx;
        const dy = pointerY - cy;
        const dist = Math.hypot(dx, dy);
        if (dist < radius) {
          const p = Math.exp(-(dist * dist) / (2 * 64 * 64));
          const isIcon = el.classList.contains("ico3d");
          const maxScale = isIcon ? 1.24 : 1.045;
          const sc = 1 + (maxScale - 1) * p;
          const maxTilt = isIcon ? 16 : 6;
          const ry = Math.max(-maxTilt, Math.min(maxTilt, (dx / (rc.width * 0.5 + 36)) * maxTilt * p));
          const rx = Math.max(-maxTilt, Math.min(maxTilt, -(dy / (rc.height * 0.5 + 36)) * maxTilt * p));
          const tz = (isIcon ? 18 : 6) * p;
          const mx = Math.max(0, Math.min(100, ((pointerX - rc.left) / Math.max(1, rc.width)) * 100));
          const my = Math.max(0, Math.min(100, ((pointerY - rc.top) / Math.max(1, rc.height)) * 100));
          el.classList.add("lg-near");
          el.style.setProperty("--lg-scale", sc.toFixed(3));
          el.style.setProperty("--lg-rx", `${rx.toFixed(2)}deg`);
          el.style.setProperty("--lg-ry", `${ry.toFixed(2)}deg`);
          el.style.setProperty("--lg-tz", `${tz.toFixed(1)}px`);
          el.style.setProperty("--mx", `${mx.toFixed(1)}%`);
          el.style.setProperty("--my", `${my.toFixed(1)}%`);
        } else if (el.classList.contains("lg-near")) {
          el.classList.remove("lg-near");
          el.style.removeProperty("--lg-scale");
          el.style.removeProperty("--lg-rx");
          el.style.removeProperty("--lg-ry");
          el.style.removeProperty("--lg-tz");
        }
      });
    };

    const findNearTarget = (x, y) => {
      const candidates = document.querySelectorAll(SELECTOR);
      let best = null;
      let bestDist = 18;
      for (const el of candidates) {
        if (el.offsetParent === null) continue;
        const rc = el.getBoundingClientRect();
        if (rc.width < 12 || rc.height < 12) continue;
        const dx = Math.max(rc.left - x, 0, x - rc.right);
        const dy = Math.max(rc.top - y, 0, y - rc.bottom);
        const dist = Math.hypot(dx, dy);
        if (dist < bestDist) {
          bestDist = dist;
          best = el;
        }
      }
      return best;
    };

    const updateCardSpecular = () => {
      document.querySelectorAll(SPEC_CARDS).forEach((card) => {
        if (card.offsetParent === null) return;
        const rc = card.getBoundingClientRect();
        if (pointerX >= rc.left - 80 && pointerX <= rc.right + 80 && pointerY >= rc.top - 80 && pointerY <= rc.bottom + 80) {
          card.style.setProperty("--gx", `${(pointerX - rc.left).toFixed(1)}px`);
          card.style.setProperty("--gy", `${(pointerY - rc.top).toFixed(1)}px`);
          if (card.matches(TILT_CARDS) && pointerX >= rc.left && pointerX <= rc.right && pointerY >= rc.top && pointerY <= rc.bottom) {
            const nx = (pointerX - rc.left) / Math.max(1, rc.width) - 0.5;
            const ny = (pointerY - rc.top) / Math.max(1, rc.height) - 0.5;
            card.style.setProperty("--card-rx", `${(-ny * 5.2).toFixed(2)}deg`);
            card.style.setProperty("--card-ry", `${(nx * 5.2).toFixed(2)}deg`);
          } else {
            card.style.removeProperty("--card-rx");
            card.style.removeProperty("--card-ry");
          }
        } else {
          card.style.removeProperty("--gx");
          card.style.removeProperty("--gy");
          card.style.removeProperty("--card-rx");
          card.style.removeProperty("--card-ry");
        }
      });
    };

    const step = () => {
      rafId = 0;
      if (state.appearance !== "liquid_glass") {
        lens.classList.remove("visible", "docked");
        clearMag();
        resetWave();
        return;
      }
      if (pointerDirty) {
        pointerDirty = false;
        updateProximityWave();
        updateCardSpecular();
        const overText = lastTargetEl && lastTargetEl.closest ? lastTargetEl.closest("input, textarea, select, pre, code") : null;
        let el = lastTargetEl && lastTargetEl.closest ? lastTargetEl.closest(SELECTOR) : null;
        if (!el && !overText) el = findNearTarget(pointerX, pointerY);
        if (el && el.offsetParent !== null) {
          lens.classList.remove("dimmed");
          const rc = el.getBoundingClientRect();
          const pad = 5;
          tgt.x = rc.left - pad;
          tgt.y = rc.top - pad;
          tgt.w = rc.width + pad * 2;
          tgt.h = rc.height + pad * 2;
          const cs = parseFloat(getComputedStyle(el).borderRadius) || 10;
          tgt.r = Math.min(28, cs + 5);
          const lx = Math.max(0, Math.min(100, ((pointerX - tgt.x) / Math.max(1, tgt.w)) * 100));
          const ly = Math.max(0, Math.min(100, ((pointerY - tgt.y) / Math.max(1, tgt.h)) * 100));
          lens.style.setProperty("--lx", `${lx.toFixed(1)}%`);
          lens.style.setProperty("--ly", `${ly.toFixed(1)}%`);
          if (dockedEl !== el) {
            clearMag();
            dockedEl = el;
            dockedEl.classList.add("lg-magnified");
          }
          lens.classList.add("visible", "docked");
        } else {
          clearMag();
          if (overText) {
            lens.classList.add("dimmed");
          } else {
            lens.classList.remove("dimmed");
          }
          tgt.w = 34;
          tgt.h = 34;
          tgt.r = 17;
          tgt.x = pointerX - 17;
          tgt.y = pointerY - 17;
          lens.style.setProperty("--lx", "38%");
          lens.style.setProperty("--ly", "26%");
          lens.classList.add("visible");
          lens.classList.remove("docked");
        }
      }
      const k = 0.28;
      cur.x += (tgt.x - cur.x) * k;
      cur.y += (tgt.y - cur.y) * k;
      cur.w += (tgt.w - cur.w) * k;
      cur.h += (tgt.h - cur.h) * k;
      cur.r += (tgt.r - cur.r) * k;

      const vx = pointerX - lastPX;
      const vy = pointerY - lastPY;
      lastPX += vx * 0.35;
      lastPY += vy * 0.35;
      const speed = Math.min(28, Math.hypot(vx, vy));
      const sx = dockedEl ? 1 : (1 + speed * 0.008);
      const sy = dockedEl ? 1 : (1 - speed * 0.004);
      rimAngle = (rimAngle + 1.8) % 360;
      lens.style.setProperty("--ang", `${rimAngle.toFixed(1)}deg`);

      lens.style.transform = `translate3d(${cur.x.toFixed(2)}px, ${cur.y.toFixed(2)}px, 0) scale(${sx.toFixed(3)}, ${sy.toFixed(3)})`;
      lens.style.width = `${cur.w.toFixed(1)}px`;
      lens.style.height = `${cur.h.toFixed(1)}px`;
      lens.style.borderRadius = `${cur.r.toFixed(1)}px`;

      const settled =
        Math.abs(tgt.x - cur.x) < 0.2 &&
        Math.abs(tgt.y - cur.y) < 0.2 &&
        Math.abs(tgt.w - cur.w) < 0.2 &&
        Math.abs(tgt.h - cur.h) < 0.2 &&
        speed < 0.3;
      if (!settled) {
        rafId = requestAnimationFrame(step);
      }
    };

    const kick = () => {
      if (!rafId && state.appearance === "liquid_glass") {
        rafId = requestAnimationFrame(step);
      }
    };

    document.addEventListener("pointermove", (e) => {
      if (state.appearance !== "liquid_glass") return;
      if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      pointerX = e.clientX;
      pointerY = e.clientY;
      lastTargetEl = e.target;
      pointerDirty = true;
      kick();
    }, { passive: true });

    document.addEventListener("pointerdown", () => {
      if (dockedEl && state.appearance === "liquid_glass") {
        dockedEl.classList.add("lg-pressed");
      }
    }, { passive: true });
    document.addEventListener("pointerup", () => {
      if (dockedEl) dockedEl.classList.remove("lg-pressed");
    }, { passive: true });
    document.addEventListener("pointerleave", () => {
      clearMag();
      resetWave();
      lens.classList.remove("visible", "docked");
    });

    const onViewportShift = () => {
      if (state.appearance !== "liquid_glass" || !dockedEl) return;
      if (dockedEl.offsetParent === null) {
        clearMag();
        lens.classList.remove("docked");
        return;
      }
      const rc = dockedEl.getBoundingClientRect();
      if (rc.bottom < 0 || rc.top > window.innerHeight || rc.right < 0 || rc.left > window.innerWidth) {
        clearMag();
        lens.classList.remove("docked");
        return;
      }
      const pad = 5;
      tgt.x = rc.left - pad;
      tgt.y = rc.top - pad;
      tgt.w = rc.width + pad * 2;
      tgt.h = rc.height + pad * 2;
      kick();
    };
    window.addEventListener("scroll", onViewportShift, { capture: true, passive: true });
    window.addEventListener("resize", onViewportShift, { passive: true });

    lgEngineState = {
      clearDock() {
        clearMag();
        resetWave();
        lens.classList.remove("docked");
      },
      stop() {
        if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
        clearMag();
        resetWave();
        lens.classList.remove("visible", "docked");
      },
    };
    return lgEngineState;
  }

  let selectedDiscoverCc = "AE";
  async function loadRegionsStatus() {
    try {
      const res = await api("/api/regions/status");
      const counts = res.country_counts || {};
      document.querySelectorAll("[data-cc-cnt]").forEach((el) => {
        const cc = el.dataset.ccCnt;
        const n = counts[cc] || 0;
        el.textContent = String(n);
        const chip = el.closest("[data-reg-cc]");
        if (chip) chip.classList.toggle("has-nodes", n > 0);
      });
    } catch {}
  }

  function setBtnLoading(btn, busy) {
    if (!btn) return;
    btn.disabled = !!busy;
    btn.classList.toggle("is-loading", !!busy);
  }

  async function discoverRegionServers(targetCc) {
    const target = (targetCc || selectedDiscoverCc || "AE").trim().toUpperCase();
    const btn1 = $("vpnDiscoverCountryBtn");
    const btn2 = $("vpnDiscoverArabBtn");
    const btn3 = $("mDiscoverRegionBtn");
    const lbl = $("vpnDiscoverStatusLbl");
    [btn1, btn2, btn3].forEach((b) => setBtnLoading(b, true));
    if (lbl) {
      lbl.hidden = false;
      lbl.textContent = state.lang === "en"
        ? `🛰️ Scanning live feeds & GeoIP-verifying servers for ${target}…`
        : `🛰️ در حال جستجو، تست پینگ زنده و تأیید GeoIP سرورهای واقعی برای ${target}…`;
    }
    try {
      const res = await api("/api/regions/discover", {
        method: "POST",
        body: JSON.stringify({ country_code: target, max_results: 12, ...getProbeModeFlags() }),
      });
      const rep = res.report || {};
      if (res.vpn_status) {
        vpnState.status = res.vpn_status;
        renderVpnStatus(res.vpn_status);
      }
      await loadRegionsStatus();
      if (typeof loadExitCandidates === "function") loadExitCandidates(false).catch(() => {});
      if (lbl) {
        lbl.textContent = `${rep.ok ? "✅" : "⚠️"} ${rep.note || ""} (${rep.elapsed_ms || 0}ms)`;
      }
      toast(rep.note || `Scanned ${target}`, !rep.ok);
    } catch (e) {
      if (lbl) lbl.textContent = `❌ ${e.message}`;
      toast(e.message, true);
    } finally {
      [btn1, btn2, btn3].forEach((b) => setBtnLoading(b, false));
    }
  }

  function applyUiScale(scale) {
    const clean = ["90", "100", "110", "125"].includes(String(scale)) ? String(scale) : "auto";
    if (clean === "auto") {
      document.documentElement.removeAttribute("data-ui-scale");
    } else {
      document.documentElement.setAttribute("data-ui-scale", clean);
    }
    if ($("sUiScale")) $("sUiScale").value = clean;
  }

  function closeMobileDrawer() {
    if ($("appShell")) $("appShell").classList.remove("drawer-open");
    if ($("navBackdrop")) $("navBackdrop").hidden = true;
  }

  function initResponsiveLayout() {
    const shell = $("appShell");
    const ws = document.querySelector(".workspace");
    if (shell && (localStorage.getItem("echelon_sidebar_collapsed") === "1" || localStorage.getItem("aetherglass_sidebar_collapsed") === "1")) {
      shell.classList.add("sidebar-collapsed");
    }
    if ($("sidebarToggleBtn") && shell) {
      $("sidebarToggleBtn").addEventListener("click", () => {
        const collapsed = shell.classList.toggle("sidebar-collapsed");
        localStorage.setItem("echelon_sidebar_collapsed", collapsed ? "1" : "0");
      });
    }
    if ($("mobileMenuBtn") && shell) {
      $("mobileMenuBtn").addEventListener("click", () => {
        const open = shell.classList.toggle("drawer-open");
        if ($("navBackdrop")) $("navBackdrop").hidden = !open;
      });
    }
    if ($("navBackdrop")) {
      $("navBackdrop").addEventListener("click", closeMobileDrawer);
    }
    if ($("mobileLangBtn") && $("langToggleBtn")) {
      $("mobileLangBtn").addEventListener("click", () => $("langToggleBtn").click());
    }
    if ($("mobileThemeBtn") && $("themeToggleBtn")) {
      $("mobileThemeBtn").addEventListener("click", () => $("themeToggleBtn").click());
    }
    const triggerFullExit = async () => {
      toast(state.lang === "en" ? "Closing Echelon completely…" : "در حال بستن کامل برنامه…");
      try {
        await api("/api/app/exit", { method: "POST", body: "{}" });
      } catch {}
    };
    if ($("appExitBtn")) $("appExitBtn").addEventListener("click", triggerFullExit);
    if ($("mobileExitBtn")) $("mobileExitBtn").addEventListener("click", triggerFullExit);

    let sparklineRaf = 0;
    const updateLayoutMetrics = () => {
      const w = ws ? ws.clientWidth : window.innerWidth;
      const mode = w < 640 ? "narrow" : (w < 980 ? "compact" : "wide");
      if (mode !== "narrow") closeMobileDrawer();
      document.documentElement.dataset.layoutMode = mode;
      document.documentElement.dataset.dpr = String(window.devicePixelRatio || 1);
      if (!sparklineRaf && typeof drawTrafficSparkline === "function") {
        sparklineRaf = requestAnimationFrame(() => {
          sparklineRaf = 0;
          drawTrafficSparkline();
        });
      }
    };
    updateLayoutMetrics();
    window.addEventListener("resize", updateLayoutMetrics);
    if (typeof ResizeObserver === "function" && ws) {
      new ResizeObserver(updateLayoutMetrics).observe(ws);
    }
  }

  function applyAppearance(mode) {
    const clean = mode === "static" ? "static" : "liquid_glass";
    state.appearance = clean;
    document.documentElement.setAttribute("data-appearance", clean);
    if ($("sAppearance")) $("sAppearance").value = clean;
    if ($("appearanceToggleBtn")) {
      $("appearanceToggleBtn").textContent = clean === "liquid_glass" ? "💧" : "◻";
      $("appearanceToggleBtn").title = clean === "liquid_glass"
        ? "Appearance: Liquid Glass (click for Static)"
        : "Appearance: Static (click for Liquid Glass)";
    }
    const eng = initLiquidGlassEngine();
    const s3d = initSpatial3dCanvas();
    if (clean === "static") {
      if (eng) eng.stop();
      if (s3d) s3d.stop();
    } else if (s3d) {
      s3d.start();
    }
  }

  function applyTheme(theme) {
    state.theme = theme;
    if ($("sTheme")) $("sTheme").value = theme;
    let effective = theme;
    if (theme === "system") {
      effective = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
    document.documentElement.setAttribute("data-theme", effective);
    if ($("themeToggleBtn")) {
      const iconMap = { dark: "🌙", amoled: "⬛", light: "☀️", system: "◐" };
      $("themeToggleBtn").textContent = iconMap[theme] || "🌙";
      $("themeToggleBtn").title = `Theme: ${theme} (click to cycle)`;
    }
  }

  async function persistQuickSettings(patch) {
    if (!state.settings) return;
    const next = { ...state.settings, ...patch };
    try {
      const res = await api("/api/settings", { method: "POST", body: JSON.stringify(next) });
      state.settings = res.settings;
    } catch (_) {}
  }

  function switchTab(tab) {
    if (lgEngineState && lgEngineState.clearDock) lgEngineState.clearDock();
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-view").forEach((v) => v.classList.toggle("active", v.id === "tab-" + tab));
    const activeLbl = document.querySelector(`.nav-btn[data-tab="${tab}"] .nav-lbl`);
    if ($("mobileTabLbl") && activeLbl) $("mobileTabLbl").textContent = activeLbl.textContent;
    closeMobileDrawer();
    if (tab === "settings") loadDiagnostics();
    if (tab === "vpn") { refreshVpnStatus(); loadRegionsStatus(); }
    requestAnimationFrame(() => document.querySelectorAll(".sub-nav, .seg-tabs, .depth-switcher").forEach((c) => {
      if (typeof updatePillGlide === "function") updatePillGlide(c);
    }));
  }

  async function renderQrSvg(text, boxEl) {
    try {
      const res = await fetch("/api/qr?text=" + encodeURIComponent(text));
      if (!res.ok || !boxEl) return;
      const svgText = await res.text();
      const doc = new DOMParser().parseFromString(svgText, "image/svg+xml");
      const svgEl = doc.documentElement;
      if (svgEl && svgEl.nodeName.toLowerCase() === "svg") {
        boxEl.replaceChildren(document.importNode(svgEl, true));
      }
    } catch (_) {}
  }

  function baseOrigin() {
    if (state.health && state.health.lan_share && state.health.lan_url) {
      return state.health.lan_url;
    }
    return location.origin;
  }

  function updateTopology() {
    const chain = $("mixChainMode").value;
    const incM = $("mixIncMasque").checked;
    const incL = $("mixIncLantern").checked;
    const h1 = $("topoHop1");
    const h2 = $("topoHop2");
    const a2 = $("topoArrow2");
    h1.classList.remove("hidden-hop");
    h2.classList.remove("hidden-hop");
    a2.style.display = "";

    const psOn = $("psiphonEnabled") && $("psiphonEnabled").checked;
    const psUseExit = $("psiphonUseExit") && $("psiphonUseExit").checked;
    const psReg = ($("psiphonRegion") ? $("psiphonRegion").value : "DE") || "DE";
    if (psOn && psUseExit) {
      h1.innerHTML = incM ? `<span>🎭</span><strong>MASQUE Entry</strong>` : `<span>🌀</span><strong>Psiphon (${esc(psReg)})</strong>`;
      if (incM) {
        h2.innerHTML = `<span>🌀</span><strong>Psiphon Exit (${esc(psReg)})</strong>`;
      } else {
        h2.classList.add("hidden-hop");
        a2.style.display = "none";
      }
    } else if (chain === "masque_to_lantern" && incM && incL) {
      h1.innerHTML = `<span>🎭</span><strong>MASQUE Entry</strong>`;
      h2.innerHTML = `<span>🏮</span><strong>Lantern Exit</strong>`;
    } else if (chain === "lantern_to_masque" && incM && incL) {
      h1.innerHTML = `<span>🏮</span><strong>Lantern Entry</strong>`;
      h2.innerHTML = `<span>🎭</span><strong>MASQUE Exit</strong>`;
    } else if (chain === "both" && incM && incL) {
      h1.innerHTML = `<span>🎭⇄🏮</span><strong>Dual-Hop Chain</strong>`;
      h2.innerHTML = `<span>⚡</span><strong>Unified Pool</strong>`;
    } else {
      const parts = [];
      if (incM) parts.push("MASQUE");
      if (incL) parts.push("Lantern");
      if ($("mixIncCustom").checked) parts.push("Custom");
      h1.innerHTML = `<span>⚡</span><strong>${esc(parts.join(" + ") || "Direct")}</strong>`;
      h2.classList.add("hidden-hop");
      a2.style.display = "none";
    }

    const svgWrap = $("topoSvgWrap");
    if (svgWrap) {
      const mMode = ($("mMode") ? $("mMode").value : "h2").toUpperCase();
      const pinOn = $("exitEnabled") && $("exitEnabled").checked;
      const strictOn = $("exitStrict") && $("exitStrict").checked;
      const hopA = incM ? `MASQUE (${mMode})` : "Direct";
      const hopB = (psOn && psUseExit)
        ? `Psiphon Exit (${psReg})${strictOn ? " [Strict]" : ""}`
        : (pinOn ? `Pinned-Exit${strictOn ? " [Strict]" : " [Failover]"}` : (incL ? "Lantern Pool" : "Direct"));
      svgWrap.innerHTML = `<svg viewBox="0 0 760 64" xmlns="http://www.w3.org/2000/svg">
        <defs><linearGradient id="tg" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#38bdf8"/><stop offset="50%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#8b5cf6"/></linearGradient></defs>
        <rect x="6" y="14" width="120" height="36" rx="12" fill="rgba(15,23,42,.86)" stroke="#334155"/>
        <text x="66" y="36" fill="#e2e8f0" font-size="12" font-family="monospace" text-anchor="middle">Device</text>
        <path class="topo-flow-line" d="M 126 32 C 155 32, 175 32, 205 32" fill="none" stroke="url(#tg)" stroke-width="2.6" stroke-dasharray="6 4"/>
        <rect x="205" y="14" width="164" height="36" rx="12" fill="rgba(30,41,59,.88)" stroke="#3b82f6"/>
        <text x="287" y="36" fill="#93c5fd" font-size="12" font-family="monospace" text-anchor="middle">${esc(hopA)}</text>
        <path class="topo-flow-line" d="M 369 32 C 395 32, 420 32, 445 32" fill="none" stroke="url(#tg)" stroke-width="2.6" stroke-dasharray="6 4"/>
        <rect x="445" y="14" width="180" height="36" rx="12" fill="rgba(30,27,75,.88)" stroke="#8b5cf6"/>
        <text x="535" y="36" fill="#c4b5fd" font-size="12" font-family="monospace" text-anchor="middle">${esc(hopB)}</text>
        <path class="topo-flow-line" d="M 625 32 L 675 32" fill="none" stroke="#10b981" stroke-width="2.6" stroke-dasharray="6 4"/>
        <rect x="675" y="14" width="80" height="36" rx="12" fill="rgba(6,78,59,.88)" stroke="#10b981"/>
        <text x="715" y="36" fill="#6ee7b7" font-size="12" font-family="monospace" text-anchor="middle">Web</text>
      </svg>`;
    }
    const activeSni = ($("mCustomSni") && $("mCustomSni").value.trim()) || ($("mSni") && $("mSni").value) || "consumer-masque.cloudflareclient.com";
    const activePort = ($("mPort") && $("mPort").value) || "random";
    const activeMode = ($("mMode") && $("mMode").value === "h3") ? "H3 (QUIC/TLS1.3)" : "H2 (TCP/TLS1.2)";
    if ($("teleSni")) $("teleSni").textContent = `SNI: ${activeSni}`;
    if ($("telePort")) $("telePort").textContent = `Port: ${activePort}`;
    if ($("teleMode")) $("teleMode").textContent = activeMode;
    if ($("teleStealth")) {
      const abOn = $("mixAdBlock") ? $("mixAdBlock").checked : true;
      $("teleStealth").textContent = abOn ? `Stealth AdBlock (${$("abMode") ? $("abMode").value : "stealth"})` : "AdBlock Off";
      $("teleStealth").className = "tele-pill" + (abOn ? " ok" : "");
    }
    if ($("mixWhiteSniChips")) {
      $("mixWhiteSniChips").querySelectorAll("[data-wsni]").forEach((b) => b.classList.toggle("active", b.dataset.wsni === activeSni));
    }
    if ($("mixWhitePortChips")) {
      $("mixWhitePortChips").querySelectorAll("[data-wport]").forEach((b) => b.classList.toggle("active", b.dataset.wport === activePort));
    }
  }

  function subTokenParam() {
    const tok = state.settings && state.settings.sub_token ? state.settings.sub_token.trim() : "";
    return tok ? `&token=${encodeURIComponent(tok)}` : "";
  }

  function updateLanReachBar() {
    const pill = $("mixLanReachPill");
    const btn = $("mixEnableLanBtn");
    if (!pill) return;
    if (state.health && state.health.lan_share && state.health.lan_url) {
      pill.textContent = `LAN Ready (QR) · ${state.health.lan_url}`;
      pill.className = "badge";
      if (btn) btn.hidden = true;
    } else {
      pill.textContent = state.lang === "en" ? "PC Only (127.0.0.1) — Enable LAN for mobile QR" : "PC Only (127.0.0.1) — برای QR گوشی LAN را فعال کنید";
      pill.className = "badge warn";
      if (btn) btn.hidden = false;
    }
  }

  function renderCompatibilityStrip(compat) {
    const strip = $("mixCompatStrip");
    if (!strip || !compat) return;
    strip.hidden = false;
    const pills = [
      ["Clash", compat.clash_nodes || 0],
      ["Hiddify", compat.hiddify_nodes || 0],
      ["sing-box Std", compat.singbox_std_nodes || 0],
      ["v2rayN/NG", compat.standard_link_nodes || 0],
      ["MASQUE", compat.masque_nodes || 0],
    ];
    const warns = compat.warnings || [];
    strip.innerHTML = pills.map(([name, cnt]) =>
      `<span class="compat-pill ${cnt > 0 ? "" : "warn"}">${esc(name)}: ${cnt}</span>`
    ).join("") + (warns.length
      ? `<div class="compat-warn-text"><span>⚠️ ${esc(warns[0])}</span><button class="btn sm primary" id="mixAutoFixCompatBtn" type="button">${state.lang === "en" ? "✨ Auto-Fix" : "✨ رفع خودکار"}</button></div>`
      : "");
    const fixBtn = $("mixAutoFixCompatBtn");
    if (fixBtn) {
      fixBtn.addEventListener("click", async () => {
        if ($("mixIncLantern")) $("mixIncLantern").checked = true;
        if ($("mSni")) $("mSni").value = "consumer-masque.cloudflareclient.com";
        await fetchLantern(false).catch(() => {});
        await generateMixed(false);
        toast(state.lang === "en" ? "Lantern + official SNI enabled ✓" : "Lantern + SNI رسمی فعال شدند ✓");
      });
    }
  }

  function updateSubUrls() {
    const origin = baseOrigin();
    const fmt = $("mixFormat").value;
    const chain = $("mixChainMode").value.replace(/_/g, "-");
    const subFmt = state.subFmt || (fmt === "clash" ? "clash" : fmt === "singbox" ? "singbox" : fmt === "singbox_std" ? "singbox_std" : fmt.startsWith("xray") ? "xray" : fmt === "links_std_b64" ? "links_std_b64" : "links");
    const tok = subTokenParam();
    const url = `${origin}/sub?mode=mixed&format=${subFmt}&chain=${chain}` + (fmt === "links_b64" && subFmt === "links" ? "&encode=base64" : "") + tok;
    $("mixSubUrl").value = url;
    $("lSubUrl").textContent = `${origin}/sub?mode=lantern${tok}`;
    renderQrSvg(url, $("mixQrBox"));
    updateLanReachBar();

    const list = [
      ["Auto-Detect (Recommended)", `${origin}/sub?mode=mixed&format=auto&chain=${chain}${tok}`],
      ["Mixed Clash / Mihomo YAML", `${origin}/sub?mode=mixed&format=clash&chain=${chain}${tok}`],
      ["Mixed Hiddify JSON (MASQUE)", `${origin}/sub?mode=mixed&format=singbox&chain=${chain}${tok}`],
      ["Mixed sing-box Standard JSON", `${origin}/sub?mode=mixed&format=singbox_std&chain=${chain}${tok}`],
      ["v2rayNG / v2rayN / Happ (Base64)", `${origin}/sub?mode=mixed&format=links_std_b64${tok}`],
      ["Mixed Base64 Sub (+MASQUE)", `${origin}/sub?mode=mixed&format=links_b64${tok}`],
      ["Mixed Raw Links", `${origin}/sub?mode=mixed&format=links${tok}`],
      ["MASQUE Only Links", `${origin}/sub?mode=masque&format=links${tok}`],
      ["Lantern Only Links", `${origin}/sub?mode=lantern&format=links${tok}`],
      ["Lantern sing-box JSON", `${origin}/sub?mode=lantern&format=singbox${tok}`],
    ];
    $("subEndpointsList").innerHTML = list
      .map(([lbl, u]) => `<div class="sub-item"><div><strong>${esc(lbl)}</strong><div class="muted small mono ltr">${esc(u)}</div></div><button class="btn sm" data-copy-url="${esc(u)}" type="button">${esc(t("copy"))}</button></div>`)
      .join("");
    $("subEndpointsList").querySelectorAll("[data-copy-url]").forEach((b) => {
      b.addEventListener("click", () => copyText(b.dataset.copyUrl));
    });
  }

  function currentLiveKey() {
    const priv = $("mPrivKey").value.trim();
    const pub = $("mPubKey").value.trim();
    const ipv4 = $("mIpv4").value.trim();
    const ipv6 = $("mIpv6").value.trim();
    if (priv && pub && ipv4) {
      return {
        id: state.activeKey ? state.activeKey.id : "manual",
        label: state.activeKey ? state.activeKey.label : "Manual",
        private_key: priv,
        endpoint_pub_key: pub,
        ipv4,
        ipv6,
        license: state.activeKey ? state.activeKey.license : null,
        access_token: state.activeKey ? state.activeKey.access_token : null,
        created_at: state.activeKey ? state.activeKey.created_at : "",
        source: state.activeKey ? state.activeKey.source : "manual",
      };
    }
    return state.activeKey;
  }

  function collectMasqueSettings() {
    return {
      os: state.os,
      client: state.client,
      mode: $("mMode").value,
      hd_mode: $("mHdMode").value,
      count: parseInt($("mCount").value, 10) || 3,
      region: $("mRegion").value,
      endpoint: $("mEndpoint").value,
      port: $("mPort").value,
      sni: ($("mCustomSni") && $("mCustomSni").value.trim()) ? $("mCustomSni").value.trim() : $("mSni").value,
      dns: $("mDns").value,
      node_name: $("mNodeName").value,
      with_v6: $("mWithV6").checked,
      fragment: $("mFragment").checked,
      geo_source: $("mGeoSource").value,
      l4: $("mL4").checked,
      mahsa_fmt: $("mMahsaFmt").value,
      noise: $("mNoise").value,
      mtu: $("mMtu").value.trim() || "1280",
      keep_alive: $("mKeepAlive").value.trim() || "5",
      fingerprint: $("mFingerprint") ? $("mFingerprint").value : "firefox",
      pinned_endpoints: state.pinnedEndpoints,
      random_seed: state.randomSeed,
    };
  }

  function collectAdBlockSettings() {
    const mode = $("abMode") ? $("abMode").value : "stealth";
    const silent_drop = $("abSilentDrop") ? $("abSilentDrop").checked : true;
    const anti_adblock_bypass = $("abAntiBypass") ? $("abAntiBypass").checked : true;
    const dns_stealth_noerror = $("abDnsNoError") ? $("abDnsNoError").checked : true;
    const provEls = Array.from(document.querySelectorAll(".ab-prov"));
    const providers = provEls.length
      ? provEls.filter((x) => x.checked).map((x) => x.value)
      : ["category_ads", "adguard", "oisd", "hagezi_pro", "iran_persian_ads"];
    const splitLines = (id) => ($(id) ? $(id).value : "")
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    const ab = {
      mode,
      anti_adblock_bypass,
      silent_drop,
      dns_stealth_noerror,
      providers,
      custom_lists: splitLines("abCustomLists"),
      custom_whitelist: splitLines("abWhitelist"),
      custom_blacklist: splitLines("abBlacklist"),
    };
    updateStealthBadge(ab, $("mixAdBlock") ? $("mixAdBlock").checked : true);
    return ab;
  }

  function updateStealthBadge(ab, enabled) {
    const b = $("abStealthBadge");
    if (!b) return;
    if (!enabled) {
      b.textContent = "Disabled";
      b.className = "badge warn";
      return;
    }
    let sc = 0;
    if (ab.silent_drop && ab.mode !== "strict") sc += 35;
    if (ab.anti_adblock_bypass && ab.mode !== "strict") sc += 30;
    if (ab.dns_stealth_noerror && ab.mode !== "strict") sc += 20;
    if ((ab.providers && ab.providers.length) || (ab.custom_lists && ab.custom_lists.length)) sc += 15;
    b.textContent = `Stealth ${Math.min(100, sc)}/100`;
    b.className = "badge" + (sc >= 65 ? "" : " warn");
  }

  function applyAdBlockSettingsToUI(ab, enabled) {
    if (!ab) return;
    if ($("abMode") && ab.mode) $("abMode").value = ab.mode;
    if ($("abSilentDrop")) $("abSilentDrop").checked = ab.silent_drop !== false;
    if ($("abAntiBypass")) $("abAntiBypass").checked = ab.anti_adblock_bypass !== false;
    if ($("abDnsNoError")) $("abDnsNoError").checked = ab.dns_stealth_noerror !== false;
    if (Array.isArray(ab.providers)) {
      const set = new Set(ab.providers);
      document.querySelectorAll(".ab-prov").forEach((cb) => { cb.checked = set.has(cb.value); });
    }
    if ($("abWhitelist")) $("abWhitelist").value = (ab.custom_whitelist || []).join("\n");
    if ($("abBlacklist")) $("abBlacklist").value = (ab.custom_blacklist || []).join("\n");
    if ($("abCustomLists")) $("abCustomLists").value = (ab.custom_lists || []).join("\n");
    updateStealthBadge(ab, enabled !== false);
  }

  function collectMixedSettings() {
    const totalL = state.lantern && state.lantern.entries ? state.lantern.entries.length : 0;
    const selectedTags = totalL > 0 && state.selectedLanternTags.size > 0 && state.selectedLanternTags.size < totalL
      ? Array.from(state.selectedLanternTags)
      : null;
    const services = [];
    if ($("exitSvcGoogle") && $("exitSvcGoogle").checked) services.push("google");
    if ($("exitSvcAntigravity") && $("exitSvcAntigravity").checked) services.push("antigravity");
    if ($("exitSvcGemini") && $("exitSvcGemini").checked) services.push("gemini");
    if ($("exitSvcYoutube") && $("exitSvcYoutube").checked) services.push("youtube");
    const customDomains = ($("exitCustomDomains") ? $("exitCustomDomains").value : "")
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    const exitTag = $("exitServer") ? $("exitServer").value.trim() : "";
    const exitCountry = $("exitCountry") ? $("exitCountry").value.trim() : "";
    return {
      masque: collectMasqueSettings(),
      include_masque: $("mixIncMasque").checked,
      include_lantern: $("mixIncLantern").checked,
      include_custom: $("mixIncCustom").checked,
      chain_mode: $("mixChainMode").value,
      output_format: $("mixFormat").value,
      selected_lantern_tags: selectedTags,
      lantern_country: $("lCountry").value.trim() || null,
      lantern_city: $("lCity").value.trim() || null,
      ad_block: $("mixAdBlock").checked,
      adblock: collectAdBlockSettings(),
      routing_mode: $("mixRoutingMode").value,
      block_quic: $("mixBlockQuic") ? $("mixBlockQuic").checked : false,
      exit_pin: {
        enabled: $("exitEnabled") ? $("exitEnabled").checked : false,
        lantern_tag: exitTag || null,
        lantern_host: null,
        country: exitCountry || null,
        via_masque: $("exitViaMasque") ? $("exitViaMasque").checked : true,
        strict: $("exitStrict") ? $("exitStrict").checked : false,
        services,
        custom_domains: customDomains,
      },
      psiphon: {
        enabled: $("psiphonEnabled") ? $("psiphonEnabled").checked : false,
        use_as_exit: $("psiphonUseExit") ? $("psiphonUseExit").checked : false,
        mode: $("psiphonMode") ? $("psiphonMode").value : "auto",
        socks_host: $("psiphonHost") ? ($("psiphonHost").value.trim() || "127.0.0.1") : "127.0.0.1",
        socks_port: $("psiphonPort") ? (parseInt($("psiphonPort").value, 10) || 1080) : 1080,
        http_port: 8080,
        region: $("psiphonRegion") ? ($("psiphonRegion").value || "DE") : "DE",
        binary_path: null,
      },
      custom_rules: state.customRules,
      tunnel: {
        tun_enabled: $("tunEnabled") ? $("tunEnabled").checked : false,
        tun_stack: $("tunStack") ? $("tunStack").value : "mixed",
        clash_mixed_port: $("clashPort") ? (parseInt($("clashPort").value, 10) || 7890) : 7890,
        singbox_mixed_port: $("singboxPort") ? (parseInt($("singboxPort").value, 10) || 2080) : 2080,
        allow_lan: $("allowLan") ? $("allowLan").checked : true,
        dns_strategy: $("dnsStrategy") ? $("dnsStrategy").value : "prefer_ipv4",
        clash_dashboard: $("clashDash") ? $("clashDash").value : "metacubexd",
        url_test_interval: $("urlTestInt") ? (parseInt($("urlTestInt").value, 10) || 300) : 300,
        strict_exit_dns: $("strictExitDns") ? $("strictExitDns").checked : true,
      },
      sni_spoof: {
        enabled: $("spoofEnabled") ? $("spoofEnabled").checked : false,
        spoof_sni: $("spoofSni") ? ($("spoofSni").value.trim() || "www.cloudflare.com") : "www.cloudflare.com",
        replace_sni: $("spoofReplaceSni") ? $("spoofReplaceSni").checked : false,
        tls_fragment: $("spoofTlsFrag") ? $("spoofTlsFrag").checked : true,
        record_fragment: $("spoofRecFrag") ? $("spoofRecFrag").checked : false,
        padding_noise: $("spoofPadding") ? $("spoofPadding").checked : true,
        utls_fingerprint: $("spoofUtls") ? $("spoofUtls").value : "chrome",
        fragment_length: $("spoofFragLen") ? ($("spoofFragLen").value.trim() || "20-80") : "20-80",
        fragment_interval: $("spoofFragInt") ? ($("spoofFragInt").value.trim() || "10-20") : "10-20",
        allow_insecure: $("spoofAllowInsecure") ? $("spoofAllowInsecure").checked : false,
        apply_to_masque: $("spoofApplyMasque") ? $("spoofApplyMasque").checked : true,
        apply_to_proxies: $("spoofApplyProxies") ? $("spoofApplyProxies").checked : true,
        ech_enabled: $("sniEchEnabled") ? $("sniEchEnabled").checked : false,
        ech_config: $("sniEchConfig") ? $("sniEchConfig").value.trim() : "",
        xray_finalmask: $("sniXrayFinalmask") ? $("sniXrayFinalmask").checked : false,
      },
    };
  }

  function applyMixedSettingsToUI(ms) {
    if (!ms) return;
    $("mixIncMasque").checked = ms.include_masque !== false;
    $("mixIncLantern").checked = ms.include_lantern !== false;
    $("mixIncCustom").checked = ms.include_custom !== false;
    $("mixAdBlock").checked = ms.ad_block !== false;
    if (ms.adblock) applyAdBlockSettingsToUI(ms.adblock, ms.ad_block !== false);
    if ($("mixBlockQuic")) $("mixBlockQuic").checked = !!ms.block_quic;
    if (ms.chain_mode) $("mixChainMode").value = ms.chain_mode;
    if (ms.routing_mode) $("mixRoutingMode").value = ms.routing_mode;
    if (ms.output_format) $("mixFormat").value = ms.output_format;
    if (ms.sni_spoof) {
      const sp = ms.sni_spoof;
      if ($("spoofEnabled")) $("spoofEnabled").checked = !!sp.enabled;
      if ($("spoofSni") && sp.spoof_sni) $("spoofSni").value = sp.spoof_sni;
      if ($("spoofReplaceSni")) $("spoofReplaceSni").checked = !!sp.replace_sni;
      if ($("spoofTlsFrag")) $("spoofTlsFrag").checked = sp.tls_fragment !== false;
      if ($("spoofRecFrag")) $("spoofRecFrag").checked = !!sp.record_fragment;
      if ($("spoofPadding")) $("spoofPadding").checked = sp.padding_noise !== false;
      if ($("spoofUtls") && sp.utls_fingerprint) $("spoofUtls").value = sp.utls_fingerprint;
      if ($("spoofFragLen") && sp.fragment_length) $("spoofFragLen").value = sp.fragment_length;
      if ($("spoofFragInt") && sp.fragment_interval) $("spoofFragInt").value = sp.fragment_interval;
      if ($("spoofAllowInsecure")) $("spoofAllowInsecure").checked = !!sp.allow_insecure;
      if ($("spoofApplyMasque")) $("spoofApplyMasque").checked = sp.apply_to_masque !== false;
      if ($("spoofApplyProxies")) $("spoofApplyProxies").checked = sp.apply_to_proxies !== false;
      if ($("sniEchEnabled")) $("sniEchEnabled").checked = !!sp.ech_enabled;
      if ($("sniEchConfig")) $("sniEchConfig").value = sp.ech_config || "";
      if ($("sniXrayFinalmask")) $("sniXrayFinalmask").checked = !!sp.xray_finalmask;
    }
    if (ms.masque) {
      if (ms.masque.os) setOs(ms.masque.os);
      if (ms.masque.client) setClient(ms.masque.client);
      if (ms.masque.mode && $("mMode")) $("mMode").value = ms.masque.mode;
      if (ms.masque.region && $("mRegion")) $("mRegion").value = ms.masque.region;
      if (ms.masque.endpoint && $("mEndpoint")) $("mEndpoint").value = ms.masque.endpoint;
      if (ms.masque.port && $("mPort")) $("mPort").value = ms.masque.port;
      if (ms.masque.sni && $("mSni")) {
        const sniVal = ms.masque.sni;
        const hasOpt = Array.from($("mSni").options).some((o) => o.value === sniVal);
        if (hasOpt) {
          $("mSni").value = sniVal;
          if ($("mCustomSni")) $("mCustomSni").value = "";
        } else if ($("mCustomSni")) {
          $("mCustomSni").value = sniVal;
        }
      }
      if (ms.masque.count && $("mCount")) $("mCount").value = String(ms.masque.count);
      if (ms.masque.dns && $("mDns")) $("mDns").value = ms.masque.dns;
      if (ms.masque.hd_mode && $("mHdMode")) $("mHdMode").value = ms.masque.hd_mode;
      if (ms.masque.geo_source && $("mGeoSource")) $("mGeoSource").value = ms.masque.geo_source;
      if (ms.masque.mahsa_fmt && $("mMahsaFmt")) $("mMahsaFmt").value = ms.masque.mahsa_fmt;
      if (ms.masque.noise !== undefined && $("mNoise")) $("mNoise").value = ms.masque.noise || "";
      if (ms.masque.mtu && $("mMtu")) $("mMtu").value = ms.masque.mtu;
      if (ms.masque.keep_alive && $("mKeepAlive")) $("mKeepAlive").value = ms.masque.keep_alive;
      if (ms.masque.node_name && $("mNodeName")) $("mNodeName").value = ms.masque.node_name;
      if ($("mWithV6")) $("mWithV6").checked = ms.masque.with_v6 !== false;
      if ($("mFragment")) $("mFragment").checked = !!ms.masque.fragment;
      if ($("mL4")) $("mL4").checked = !!ms.masque.l4;
      if ($("mFingerprint") && ms.masque.fingerprint !== undefined) $("mFingerprint").value = ms.masque.fingerprint;
      state.pinnedEndpoints = ms.masque.pinned_endpoints || [];
      renderPinnedStatus();
    }
    if (ms.exit_pin) {
      if ($("exitEnabled")) $("exitEnabled").checked = !!ms.exit_pin.enabled;
      if ($("exitServer") && ms.exit_pin.lantern_tag) $("exitServer").value = ms.exit_pin.lantern_tag;
      if ($("exitCountry")) $("exitCountry").value = ms.exit_pin.country || "";
      if ($("exitViaMasque")) $("exitViaMasque").checked = ms.exit_pin.via_masque !== false;
      if ($("exitStrict")) $("exitStrict").checked = !!ms.exit_pin.strict;
      const svcs = new Set((ms.exit_pin.services || []).map((s) => s.toLowerCase()));
      if ($("exitSvcGoogle")) $("exitSvcGoogle").checked = svcs.has("google");
      if ($("exitSvcAntigravity")) $("exitSvcAntigravity").checked = svcs.has("antigravity");
      if ($("exitSvcGemini")) $("exitSvcGemini").checked = svcs.has("gemini");
      if ($("exitSvcYoutube")) $("exitSvcYoutube").checked = svcs.has("youtube");
      if ($("exitCustomDomains")) $("exitCustomDomains").value = (ms.exit_pin.custom_domains || []).join("\n");
    }
    if (ms.psiphon) {
      if ($("psiphonEnabled")) $("psiphonEnabled").checked = !!ms.psiphon.enabled;
      if ($("psiphonUseExit")) $("psiphonUseExit").checked = !!ms.psiphon.use_as_exit;
      if ($("psiphonMode") && ms.psiphon.mode) $("psiphonMode").value = ms.psiphon.mode;
      if ($("psiphonHost")) $("psiphonHost").value = ms.psiphon.socks_host || "127.0.0.1";
      if ($("psiphonPort")) $("psiphonPort").value = ms.psiphon.socks_port || 1080;
      if ($("psiphonRegion")) $("psiphonRegion").value = ms.psiphon.region || "DE";
      if ($("auditHop2Port") && !$("auditHop2Port").value && ms.psiphon.enabled && ms.psiphon.socks_port) {
        $("auditHop2Port").value = ms.psiphon.socks_port;
      }
    }
    if (ms.tunnel) {
      if ($("tunEnabled")) $("tunEnabled").checked = !!ms.tunnel.tun_enabled;
      if ($("tunStack")) $("tunStack").value = ms.tunnel.tun_stack || "mixed";
      if ($("clashPort")) $("clashPort").value = ms.tunnel.clash_mixed_port || 7890;
      if ($("singboxPort")) $("singboxPort").value = ms.tunnel.singbox_mixed_port || 2080;
      if ($("allowLan")) $("allowLan").checked = ms.tunnel.allow_lan !== false;
      if ($("dnsStrategy")) $("dnsStrategy").value = ms.tunnel.dns_strategy || "prefer_ipv4";
      if ($("clashDash")) $("clashDash").value = ms.tunnel.clash_dashboard || "metacubexd";
      if ($("urlTestInt")) $("urlTestInt").value = ms.tunnel.url_test_interval || 300;
      if ($("strictExitDns")) $("strictExitDns").checked = ms.tunnel.strict_exit_dns !== false;
    }
    state.customRules = Array.isArray(ms.custom_rules) ? ms.custom_rules : [];
    renderCustomRules();
    updateTopology();
  }

  function fillKeyFields(key) {
    state.activeKey = key;
    if (!key) {
      $("kpiMasqueVal").textContent = "—";
      return;
    }
    $("mPrivKey").value = key.private_key || "";
    $("mPubKey").value = key.endpoint_pub_key || "";
    $("mIpv4").value = key.ipv4 || "";
    $("mIpv6").value = key.ipv6 || "";
    $("kpiMasqueVal").textContent = key.label || key.ipv4;
    $("mKeyStatus").textContent = `✓ Active: ${key.label} (${key.ipv4})`;
  }

  function renderPinnedStatus() {
    const n = state.pinnedEndpoints.length;
    $("kpiPinnedVal").textContent = n > 0 ? `${n} Pinned` : "Auto";
    $("mPinnedBadge").hidden = n === 0;
    $("mClearPinnedBtn").hidden = n === 0;
    if (n > 0) $("mPinnedBadge").textContent = `${n} Pinned Clean IPs`;
  }

  function renderApiChips(chips) {
    if (!chips) return;
    $("mApiChips").innerHTML = chips
      .map((c) => {
        const suffix = c.cooldown_left_secs > 0 ? ` (${c.cooldown_left_secs}s)` : c.state === "used" ? " ✓" : c.state === "fail" ? " ✗" : "";
        return `<span class="api-chip ${esc(c.state)}" title="${esc(c.host)}">API ${c.index + 1}${esc(suffix)}</span>`;
      })
      .join("");
  }

  async function loadVault() {
    const res = await api("/api/vault");
    state.vault = res.keys || [];
    const sel = $("mVaultSelect");
    sel.innerHTML = state.vault.length
      ? state.vault.map((k) => `<option value="${esc(k.id)}">${esc(k.label)} (${esc(k.ipv4)})</option>`).join("")
      : `<option value="">— Empty Vault —</option>`;
    if (res.active_key_id) sel.value = res.active_key_id;
    const active = state.vault.find((k) => k.id === sel.value) || state.vault[0] || null;
    fillKeyFields(active);
  }

  function applyPreviewFilter() {
    const q = $("mixPreviewFilter").value.trim().toLowerCase();
    const raw = state.mixOut.text || "";
    if (!q) {
      $("mixPreview").textContent = raw;
      return;
    }
    const filtered = raw
      .split("\n")
      .filter((line) => line.toLowerCase().includes(q))
      .join("\n");
    $("mixPreview").textContent = filtered || `# No lines matching "${q}"`;
  }

  async function generateMasque() {
    const key = currentLiveKey();
    if (!key || !key.private_key || !key.endpoint_pub_key || !key.ipv4) {
      $("mPreview").textContent = "# Missing private_key, endpoint_pub_key, or ipv4. Click 'Register New Key' or 'Import from List'.";
      return;
    }
    const res = await api("/api/masque/generate", {
      method: "POST",
      body: JSON.stringify({ key, settings: collectMasqueSettings() }),
    });
    state.masqueOut = res.output;
    state.masqueLinks = res.server_links || [];
    state.aetherLinks = res.aether_links || [];
    $("mPreview").textContent = res.output.text;
    $("mOutPill").textContent = `${res.output.summary} · ${res.output.validation.valid ? "Valid ✓" : "Errors"}`;
    $("mOutPill").className = "badge" + (res.output.validation.valid ? "" : " err");
    renderServerLinksBox($("mServerLinksBox"), state.masqueLinks);
  }

  function renderServerLinksBox(container, links) {
    if (!container) return;
    if (!links || !links.length) {
      container.hidden = true;
      container.innerHTML = "";
      return;
    }
    container.hidden = false;
    container.innerHTML = links.map((item, idx) => `<div class="srv-link-row">
      <span class="badge">${esc(item.protocol || item.source || "node")}</span>
      <strong style="min-width:110px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(item.name || item.host)}</strong>
      <span class="srv-link-uri" title="${esc(item.link)}">${esc(item.link)}</span>
      <button class="btn sm" data-slcopy="${idx}" type="button">${esc(t("copy"))}</button>
      <button class="btn sm" data-slqr="${idx}" type="button">QR</button>
    </div>`).join("");
    container.querySelectorAll("[data-slcopy]").forEach((b) => {
      b.addEventListener("click", () => {
        const it = links[+b.dataset.slcopy];
        if (it && it.link) copyText(it.link);
      });
    });
    container.querySelectorAll("[data-slqr]").forEach((b) => {
      b.addEventListener("click", () => {
        const it = links[+b.dataset.slqr];
        if (it && it.link) openNodeModal(it.name || "Server", it.link);
      });
    });
  }

  function openResultModal(ctx) {
    const modal = $("resultModal");
    if (!modal) return;
    state.resultCtx = ctx;
    const links = ctx.links || [];
    $("resultModalTitle").textContent = ctx.title || t("resultModalDefaultTitle");
    $("resultModalCountBadge").textContent = `${links.length} server(s)`;
    $("resultModalSummary").textContent = ctx.summary || "";
    renderServerLinksBox($("resultModalLinksList"), links);
    const assignRow = $("resultModalAssignRow");
    const sel = $("resultModalUserSelect");
    if (assignRow && sel) {
      if (state.identities && state.identities.length) {
        assignRow.hidden = false;
        sel.innerHTML = state.identities.map((u) => `<option value="${esc(u.id)}">${esc(u.name)} (${esc(u.slug)})</option>`).join("");
      } else {
        assignRow.hidden = true;
      }
    }
    modal.hidden = false;
  }

  async function generateMixed(showPopup = false) {
    updateTopology();
    const seq = ++state.mixReqSeq;
    if (state.mixAbort) {
      try { state.mixAbort.abort(); } catch (_) {}
    }
    state.mixAbort = new AbortController();
    setStatus("busy", "Generating…");
    try {
      const res = await api("/api/mixed/generate", {
        method: "POST",
        signal: state.mixAbort.signal,
        body: JSON.stringify({ settings: collectMixedSettings(), key: currentLiveKey() }),
      });
      if (seq !== state.mixReqSeq) return;
      if (state.mixOut && state.mixOut.text) {
        state.prevMixText = state.mixOut.text;
      }
      state.mixOut = res.output;
      state.mixLinks = res.server_links || [];
      applyPreviewFilter();
      if (state.showDiff) renderDiffView();
      $("mixSummaryText").textContent = res.output.summary;
      $("mixByteInfo").textContent = `${res.output.validation.byte_len.toLocaleString()} bytes · ${res.output.validation.node_count} nodes`;
      if ($("mixWinTitle")) $("mixWinTitle").textContent = `echelon-mixed.${res.output.ext || "txt"}`;
      if (res.compatibility) renderCompatibilityStrip(res.compatibility);
      refreshVpnStatus();
      if ($("mixLinksCountBadge")) $("mixLinksCountBadge").textContent = String(state.mixLinks.length);
      if ($("mixServerLinksCard")) $("mixServerLinksCard").hidden = state.mixLinks.length === 0;
      renderServerLinksBox($("mixServerLinksList"), state.mixLinks);
      const v = res.output.validation;
      $("mixValidBadge").textContent = v.valid ? "Validated ✓" : "Validation Error";
      $("mixValidBadge").className = "badge" + (v.valid ? "" : " err");
      if ($("mixScoreBadge")) {
        const sc = typeof v.score === "number" ? v.score : (v.valid ? 100 : 0);
        $("mixScoreBadge").textContent = `Score ${sc}/100`;
        $("mixScoreBadge").className = "badge" + (sc >= 85 ? "" : sc >= 60 ? " warn" : " err");
      }
      if ($("mixHashBadge")) {
        const h = v.content_hash ? v.content_hash.slice(0, 10) : "";
        $("mixHashBadge").hidden = !h;
        $("mixHashBadge").textContent = `#${h}`;
      }
      const notes = [
        ...(v.errors || []),
        ...(v.warnings || []),
        ...(v.security_warnings || []).map((s) => `Security: ${s}`),
        ...(v.unreachable_nodes || []).map((n) => `Unreachable node: ${n}`),
      ];
      const warnCount = notes.length;
      $("mixWarnBadge").hidden = warnCount === 0;
      $("mixWarnBadge").textContent = `${warnCount} note(s)`;
      $("mixValidationDetails").innerHTML = notes.map((m) => `<div>• ${esc(m)}</div>`).join("");
      $("mixValidationDetails").hidden = true;
      if ($("mixChecksList")) {
        const checks = v.checks || [];
        $("mixChecksList").hidden = checks.length === 0;
        $("mixChecksList").innerHTML = checks.map((c) => {
          const st = c.status || (c.passed ? "pass" : "fail");
          const icon = st === "pass" ? "✓" : st === "warn" ? "⚠" : "✕";
          return `<span class="check-pill ${esc(st)}" title="${esc(c.detail || "")}">${icon} ${esc(c.name)}</span>`;
        }).join("");
      }
      updateSubUrls();
      loadSnapshots();
      setStatus("ok", t("ready"));
      if (showPopup === true) {
        openResultModal({
          title: state.lang === "en" ? "Combined Servers Ready ✓" : "سرورهای ترکیبی آماده شدند ✓",
          summary: `${res.output.summary} · Score ${v.score}/100`,
          filename: `echelon-mixed.${res.output.ext}`,
          text: res.output.text,
          links: state.mixLinks,
        });
      }
    } catch (e) {
      if (e && e.name === "AbortError") return;
      if (seq !== state.mixReqSeq) return;
      setStatus("err", e.message);
      toast(e.message, true);
    }
  }

  const GOOGLE_BLOCKED_CC = new Set(["IR", "CN", "RU", "KP", "SY", "CU", "BY", "HK", "MO"]);
  function isGoogleFriendlyCC(cc) {
    const u = String(cc || "").trim().toUpperCase();
    return u.length > 0 && !GOOGLE_BLOCKED_CC.has(u);
  }
  function isUdpProto(p) {
    return ["hysteria", "hysteria2", "hysteria2x", "hy2", "hy", "tuic"].includes(String(p || "").toLowerCase());
  }

  function populateExitSelect() {
    const sel = $("exitServer");
    if (!sel) return;
    const prev = sel.value;
    const entries = (state.lantern && state.lantern.entries) || [];
    sel.innerHTML = `<option value="">Auto (Google-friendly)</option>` +
      entries.map((e) => {
        const warn = isGoogleFriendlyCC(e.country_code) ? "" : " ⚠️";
        const cleanName = stripAtHandle(e.name || e.tag);
        const label = `${e.flag || "🌐"} ${cleanName} — ${e.host}:${e.port} (${e.protocol})${warn}`;
        return `<option value="${esc(e.tag)}">${esc(label)}</option>`;
      }).join("");
    if (prev && entries.some((e) => e.tag === prev)) {
      sel.value = prev;
    }
  }

  function renderLanternCards() {
    const entries = (state.lantern && state.lantern.entries) || [];
    $("lCards").innerHTML = entries
      .map((e, i) => {
        const checked = state.selectedLanternTags.has(e.tag) ? "checked" : "";
        const udpBadge = isUdpProto(e.protocol) ? `<span class="proto-tag">UDP</span>` : "";
        const gOk = isGoogleFriendlyCC(e.country_code);
        const gBadge = `<span class="badge ${gOk ? "" : "warn"}">${gOk ? "Google ✓" : "Google ✗"}</span>`;
        return `
          <div class="srv-card">
            <input type="checkbox" class="l-pick" data-ltag="${esc(e.tag)}" ${checked} title="Include in Mixed">
            <div class="srv-flag">${esc(e.flag || "🌐")}</div>
            <div class="srv-info">
              <div class="srv-name">${esc(stripAtHandle(e.name || e.tag))}</div>
              <div class="srv-meta">${esc(e.host)}:${esc(e.port)}</div>
            </div>
            <span class="proto-tag">${esc(e.protocol)}</span>
            ${udpBadge}
            ${gBadge}
            <button class="btn sm primary" data-lvpn="${i}" type="button" title="Connect in VPN">⚡ VPN</button>
            <button class="btn sm" data-lpin="${i}" type="button" title="Pin as Google/Antigravity Exit">📌</button>
            <button class="btn sm" data-lqr="${i}" type="button" title="QR / Deep Link">📱</button>
            <button class="btn sm" data-lcopy="${i}" type="button">${esc(t("copy"))}</button>
          </div>
        `;
      })
      .join("");

    $("lCards").querySelectorAll(".l-pick").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) state.selectedLanternTags.add(cb.dataset.ltag);
        else state.selectedLanternTags.delete(cb.dataset.ltag);
      });
    });
    $("lCards").querySelectorAll("[data-lvpn]").forEach((b) => {
      b.addEventListener("click", () => {
        const entry = entries[+b.dataset.lvpn];
        if (!entry) return;
        const cleanLbl = stripAtHandle(entry.name || entry.tag);
        connectServerInVpn(`Lantern | ${cleanLbl}`);
      });
    });
    $("lCards").querySelectorAll("[data-lpin]").forEach((b) => {
      b.addEventListener("click", () => {
        const entry = entries[+b.dataset.lpin];
        if (!entry) return;
        populateExitSelect();
        if ($("exitServer")) $("exitServer").value = entry.tag;
        if ($("exitEnabled")) $("exitEnabled").checked = true;
        switchTab("mixed");
        setSubPane("mixedSubNav", "tab-mixed", "exit");
        generateMixed();
        toast(`📌 Pinned exit: ${entry.name || entry.tag}`);
      });
    });
    $("lCards").querySelectorAll("[data-lcopy]").forEach((b) => {
      b.addEventListener("click", () => {
        const entry = entries[+b.dataset.lcopy];
        if (entry && entry.link) copyText(entry.link);
      });
    });
    $("lCards").querySelectorAll("[data-lqr]").forEach((b) => {
      b.addEventListener("click", () => openNodeModal(entries[+b.dataset.lqr]));
    });
  }

  function openNodeModal(entryOrTitle, maybeLink) {
    if (!entryOrTitle) return;
    const entry = typeof entryOrTitle === "string"
      ? { name: entryOrTitle, link: maybeLink || "", protocol: "URI", host: "", port: "" }
      : entryOrTitle;
    state.nodeModalLink = entry.link || "";
    $("nodeModalTitle").textContent = entry.name || entry.tag || "Node";
    $("nodeModalMeta").textContent = entry.host
      ? `${entry.protocol || "URI"} · ${entry.host}:${entry.port || ""}`
      : (entry.link || "");
    $("nodeModal").hidden = false;
    renderQrSvg(state.nodeModalLink, $("nodeModalQr"));
  }

  async function fetchLantern(refresh = false, sourceOverride = null) {
    setStatus("busy", "Fetching Lantern…");
    $("lErrorBox").innerHTML = "";
    const src = sourceOverride || state.lanternSource || "all";
    const q = new URLSearchParams();
    const c = $("lCountry").value.trim();
    const ct = $("lCity").value.trim();
    if (c) q.set("country", c);
    if (ct) q.set("city", ct);
    if (src) q.set("source", src);
    if (refresh) q.set("refresh", "1");
    try {
      const data = await api("/api/lantern/fetch" + (q.toString() ? "?" + q.toString() : ""));
      state.lantern = data;
      const newTags = new Set((data.entries || []).map((e) => e.tag));
      const kept = Array.from(state.selectedLanternTags).filter((t) => newTags.has(t));
      if (kept.length === 0) {
        newTags.forEach((t) => state.selectedLanternTags.add(t));
      } else {
        state.selectedLanternTags = new Set(kept);
      }
      $("kpiLanternVal").textContent = `${(data.entries || []).length} (${data.country || "IR"})`;
      if ($("lSourceStatusBadge")) {
        const sc = data.source_counts || {};
        const parts = Object.entries(sc).map(([k, v]) => `${k.replace("-official", "").replace("-mirror", "")}: ${v}`);
        $("lSourceStatusBadge").textContent = parts.length ? `${parts.join(" · ")} | Total ${(data.entries || []).length}` : `${(data.entries || []).length} servers`;
      }
      renderLanternCards();
      populateExitSelect();
      refreshVpnStatus();
      setStatus("ok", t("ready"));
    } catch (e) {
      $("lErrorBox").innerHTML = `<div class="card" style="border-color:var(--err);color:#fca5a5">${esc(e.message)}</div>`;
      setStatus("err", "Lantern Error");
    }
  }

  function renderLatencyRows(results) {
    if (results !== undefined) {
      state.lastLatencyResults = results || [];
    }
    const filter = state.latFilter || "all";
    const rows = state.lastLatencyResults.filter((r) => {
      if (filter === "ok") return r.ok;
      if (filter === "udp") return String(r.transport || "").toLowerCase() === "udp";
      if (filter === "masque") return String(r.source || "").startsWith("masque");
      if (filter === "lantern") return r.source === "lantern";
      if (filter === "psiphon") return r.source === "psiphon";
      return true;
    });
    const maxMs = Math.max(200, ...rows.filter((r) => r.ok && (r.real_delay_ms || r.latency_ms)).map((r) => r.real_delay_ms || r.latency_ms));
    $("latencyResults").innerHTML = rows
      .map((r) => {
        const effMs = r.real_delay_ms || r.latency_ms;
        const cls = !r.ok ? "bad" : effMs < 180 ? "good" : effMs < 400 ? "mid" : "bad";
        const lbl = r.ok
          ? (r.real_delay_ms ? `${r.real_delay_ms} ms (204)` : `${r.latency_ms} ms`)
          : (r.error || "failed");
        const tr = String(r.transport || "tcp").toUpperCase();
        const pct = r.ok && effMs ? Math.max(6, Math.min(100, Math.round((effMs / maxMs) * 100))) : 0;
        const barHtml = r.ok ? `<div class="lat-bar-wrap"><div class="lat-bar ${cls === "good" ? "" : cls}" style="width:${pct}%"></div></div>` : "";
        const grade = r.grade || (r.ok ? "B" : "F");
        const gCls = grade === "A+" || grade === "A" ? "" : (grade === "B" || grade === "C" ? "b-mid" : "b-bad");
        const statsParts = [];
        if (r.min_ms != null) statsParts.push(`min=${r.min_ms}ms`);
        if (r.p95_ms != null) statsParts.push(`p95=${r.p95_ms}ms`);
        if (r.jitter_ms != null) statsParts.push(`jit=${r.jitter_ms}ms`);
        if (r.loss_pct > 0) statsParts.push(`loss=${r.loss_pct}%`);
        if (r.http_status) statsParts.push(`HTTP ${r.http_status}`);
        if (r.probe_method) statsParts.push(r.probe_method);
        const statsText = statsParts.length ? ` · ${statsParts.join(" · ")}` : "";
        const scanVpnBtn = r.ok && r.source === "masque-scan"
          ? `<button class="btn sm primary" data-scan-vpn-ip="${esc(r.host)}" data-scan-vpn-port="${esc(r.port)}" type="button">⚡ VPN</button>`
          : "";
        return `<div class="lat-row">
          <div><span class="grade-badge ${gCls}">${esc(grade)}</span> <strong>${esc(stripAtHandle(r.name))}</strong> <span class="muted small mono">(${esc(r.source)} · ${esc(tr)} · ${esc(r.protocol)} · ${esc(r.host)}:${esc(r.port)}${esc(statsText)})</span></div>
          ${barHtml}
          <div class="row" style="gap:6px">${scanVpnBtn}<span class="lat-ms ${cls}">${esc(lbl)}</span></div>
        </div>`;
      })
      .join("");
    $("latencyResults").querySelectorAll("[data-scan-vpn-ip]").forEach((b) => {
      b.addEventListener("click", async () => {
        const ip = b.dataset.scanVpnIp;
        const port = String(b.dataset.scanVpnPort || "443");
        state.pinnedEndpoints = [{ server: ip, port, prefix: "Pinned Clean", latency_ms: null }];
        renderPinnedStatus();
        await generateMixed(false);
        await connectServerInVpn(ip);
      });
    });
    if ($("exportLatCsvBtn")) {
      $("exportLatCsvBtn").hidden = rows.length === 0;
    }
  }

  async function probeExitCandidates() {
    setStatus("busy", "Probing exit servers…");
    if ($("exitProbeBtn")) $("exitProbeBtn").disabled = true;
    if ($("exitCandidatesReloadBtn")) $("exitCandidatesReloadBtn").disabled = true;
    try {
      const res = await api("/api/exit/candidates?probe=1");
      const wrap = $("exitCandidatesWrap");
      const box = $("exitCandidatesList");
      if (wrap) wrap.hidden = false;
      if ($("exitCandidatesTitle")) {
        const list = res.entries || [];
        const okCnt = list.filter((e) => e.ok).length;
        $("exitCandidatesTitle").textContent = `Exit Server Candidates (${okCnt}/${list.length} reachable)`;
      }
      if (box) {
        box.hidden = false;
        box.innerHTML = (res.entries || [])
          .map((e) => {
            const tr = String(e.transport || "tcp").toUpperCase();
            const gLbl = e.google_ok ? "Google ✓" : "Google ✗";
            const latLbl = e.ok ? `${e.latency_ms} ms` : e.error || "n/a";
            const cls = !e.ok ? "bad" : e.latency_ms < 200 ? "good" : e.latency_ms < 450 ? "mid" : "bad";
            return `<div class="lat-row">
              <div><strong>${esc(e.flag || "🌐")} ${esc(e.name || e.tag)}</strong> <span class="muted small mono">(${esc(tr)} · ${esc(e.protocol)} · ${esc(e.host)}:${esc(e.port)} · ${esc(gLbl)})</span></div>
              <span class="lat-ms ${cls}">${esc(latLbl)}</span>
            </div>`;
          })
          .join("");
      }
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Probe failed");
    } finally {
      if ($("exitProbeBtn")) $("exitProbeBtn").disabled = false;
      if ($("exitCandidatesReloadBtn")) $("exitCandidatesReloadBtn").disabled = false;
    }
  }

  function renderConnectivity204(probes) {
    const grid = $("connectivity204Grid");
    if (!grid) return;
    grid.hidden = false;
    grid.innerHTML = (probes || []).map((p) => {
      const cls = p.ok ? "good" : "bad";
      const ms = p.latency_ms ? `${p.latency_ms} ms` : "—";
      const st = p.status_code ? `HTTP ${p.status_code}` : "ERR";
      return `<div class="probe-204-card">
        <div class="row" style="justify-content:space-between">
          <strong>${esc(p.name)}</strong>
          <span class="lat-ms ${cls}">${esc(st)} · ${esc(ms)}</span>
        </div>
        <div class="muted small mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(p.url)}</div>
        <div class="muted small">${esc(p.detail)}</div>
      </div>`;
    }).join("");
  }

  async function run204Suite() {
    setStatus("busy", "Testing generate_204…");
    try {
      const testUrl = $("latTestUrl") ? $("latTestUrl").value.trim() : "";
      const viaMode = $("conn204Via") ? $("conn204Via").value : "direct";
      const body = { test_url: testUrl || null };
      if (viaMode === "vpn") {
        body.use_active_vpn = true;
      } else if (viaMode === "psiphon" && $("psiphonPort")) {
        body.socks_host = $("psiphonHost") ? ($("psiphonHost").value.trim() || "127.0.0.1") : "127.0.0.1";
        body.socks_port = parseInt($("psiphonPort").value, 10) || 1080;
        const pMode = $("psiphonMode") ? $("psiphonMode").value : "auto";
        body.proxy_protocol = pMode === "local_http" ? "http" : "socks5";
      } else if (viaMode === "direct" && $("psiphonEnabled") && $("psiphonEnabled").checked && !$("conn204Via")) {
        body.socks_host = $("psiphonHost") ? ($("psiphonHost").value.trim() || "127.0.0.1") : "127.0.0.1";
        body.socks_port = parseInt($("psiphonPort").value, 10) || 1080;
      }
      const res = await api("/api/latency/connectivity", { method: "POST", body: JSON.stringify(body) });
      renderConnectivity204(res.probes || []);
      toast(`204 Connectivity: ${res.passed}/${res.total} passed`);
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "204 check failed");
    }
  }

  async function runIpLeakAudit() {
    setStatus("busy", "Running IP Leak Audit…");
    try {
      let h1 = $("auditHop1Port") ? parseInt($("auditHop1Port").value, 10) : 0;
      if ((!h1 || h1 <= 0) && vpnState.status?.state === "connected" && vpnState.status?.mixed_port) {
        h1 = vpnState.status.mixed_port;
        if ($("auditHop1Port")) $("auditHop1Port").value = h1;
      }
      const h2 = $("auditHop2Port") ? parseInt($("auditHop2Port").value, 10) : 0;
      const res = await api("/api/network/ip-leak-audit", {
        method: "POST",
        body: JSON.stringify({
          hop1_socks_port: h1 > 0 ? h1 : null,
          hop2_socks_port: h2 > 0 ? h2 : null,
          use_active_vpn: vpnState.status?.state === "connected",
          settings: collectMixedSettings(),
        }),
      });
      const badge = $("ipLeakVerdictBadge");
      if (badge) {
        badge.textContent = `${res.verdict} · ${res.clean_score}/100`;
        badge.className = "badge" + (res.verdict === "LEAK_DETECTED" ? " err" : (res.ok ? "" : " warn"));
      }
      if ($("ipLeakSummaryText")) {
        $("ipLeakSummaryText").hidden = false;
        const dnsWarn = res.dns_poison_detected ? ` · 🚨 DNS Poisoning: ${(res.dns_poison_details || []).join(", ")}` : "";
        $("ipLeakSummaryText").textContent = (res.summary || "") + dnsWarn;
      }
      const hops = [res.direct, res.hop1, res.hop2].filter(Boolean);
      if ($("ipLeakHopsGrid")) {
        $("ipLeakHopsGrid").hidden = false;
        $("ipLeakHopsGrid").innerHTML = hops.map((h) => {
          const cardCls = h.leaks_direct_ip ? "leak" : (h.reachable ? "clean" : "");
          const leakLbl = h.leaks_direct_ip ? "🚨 Direct IP Leak!" : (!h.consensus_ok && (h.checkers || []).filter((c) => c.ok).length >= 2 ? "⚠️ Split IP!" : (h.same_as_hop1 ? "⚠️ Same as Hop 1" : (h.reachable ? "✅ Isolated" : "Unreachable")));
          const gradeBadge = h.hygiene_grade ? `<span class="grade-badge ${h.hygiene_score >= 85 ? "" : h.hygiene_score >= 60 ? "b-mid" : "b-bad"}">${esc(h.hygiene_grade)} (${h.hygiene_score ?? 0})</span>` : "";
          const ispMeta = [h.city, h.isp, h.asn].filter(Boolean).join(" · ");
          const proxyFlag = h.is_proxy_flagged === true ? " · ⚠️ Proxy-Flagged" : (h.is_hosting === true ? " · Datacenter" : "");
          const checkersHtml = (h.checkers && h.checkers.length)
            ? `<div class="checker-matrix">${h.checkers.map((c) => `<span class="checker-pill ${c.ok ? "ok" : "fail"}" title="${esc(c.error || c.isp || c.colo || "")}">${esc(c.provider)}: ${esc(c.ip || "ERR")}</span>`).join("")}</div>`
            : "";
          return `<div class="leak-hop-card ${cardCls}">
            <div class="row" style="justify-content:space-between"><strong>${esc(h.label)}</strong><div class="row">${gradeBadge}<span class="badge ${h.leaks_direct_ip ? "err" : (h.reachable ? "" : "warn")}">${esc(leakLbl)}</span></div></div>
            <div class="mono small">IP: <strong>${esc(h.ip || "—")}</strong> (${esc(h.loc || "?")}) ${h.multi_site_total ? `· Sites ${h.multi_site_passed}/${h.multi_site_total}` : ""}</div>
            ${ispMeta ? `<div class="muted small">${esc(ispMeta)}${esc(proxyFlag)}</div>` : ""}
            <div class="muted small mono">via: ${esc(h.via)} · 204: ${h.generate_204_ok ? `${h.generate_204_ms || 0}ms` : "—"}</div>
            <div class="muted small">${esc(h.detail)}</div>
            ${checkersHtml}
          </div>`;
        }).join("");
      }
      if ($("ipLeakChecksList")) {
        $("ipLeakChecksList").hidden = false;
        const cfgPills = (res.config_leak_checks || []).map((c) => {
          const cls = c.status === "fail" ? "fail" : (c.status === "warn" ? "warn" : "pass");
          return `<span class="check-pill ${cls}" title="${esc(c.detail)}">${c.passed ? "✓" : "⚠"} ${esc(c.name)}</span>`;
        });
        const protoPills = (res.protocol_checks || []).map((p) => {
          return `<span class="check-pill ${p.ok ? "pass" : "warn"}" title="${esc(p.detail)}">${p.ok ? "✓" : "⚠"} ${esc(p.transport.toUpperCase())}: ${esc(p.name)}</span>`;
        });
        $("ipLeakChecksList").innerHTML = cfgPills.concat(protoPills).join("");
      }
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Leak audit failed");
    }
  }

  function updatePsiphonBadges(txt, cls = "badge") {
    [$("psiphonStatusBadge"), $("vpnPsiphonBadge")].forEach((b) => {
      if (!b) return;
      b.textContent = txt;
      b.className = cls;
    });
  }

  async function detectPsiphon() {
    setStatus("busy", "Detecting Psiphon…");
    try {
      const res = await api("/api/psiphon/detect");
      const rec = $("psiphonRecText");
      const hit = res.active_socks || res.active_http;
      if (hit) {
        if ($("psiphonHost")) $("psiphonHost").value = hit.host;
        if ($("psiphonPort")) $("psiphonPort").value = hit.port;
        if ($("psiphonMode")) $("psiphonMode").value = hit.protocol === "http" ? "local_http" : "local_socks";
        if ($("psiphonEnabled")) $("psiphonEnabled").checked = true;
        if ($("auditHop2Port")) $("auditHop2Port").value = hit.port;
        updatePsiphonBadges(`Active :${hit.port} (${hit.protocol || "socks5"} · ${hit.http_204_ms || 0}ms)`, "badge ok");
        await generateMixed(false);
        await refreshVpnStatus();
        toast(res.recommendation || `Psiphon active on :${hit.port} ✓`);
      } else {
        const lbl = (res.binaries && res.binaries.length) ? `Binary Found (${res.binaries[0].kind})` : "Not Running";
        updatePsiphonBadges(lbl, "badge warn");
        toast(res.recommendation || "No active Psiphon listener detected", true);
      }
      if (rec) {
        rec.hidden = false;
        rec.textContent = res.recommendation || "";
      }
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Psiphon detect failed");
    }
  }

  async function probePsiphon() {
    setStatus("busy", "Probing Psiphon 204…");
    try {
      const host = $("psiphonHost") ? ($("psiphonHost").value.trim() || "127.0.0.1") : "127.0.0.1";
      const port = $("psiphonPort") ? (parseInt($("psiphonPort").value, 10) || 1080) : 1080;
      const pMode = $("psiphonMode") ? $("psiphonMode").value : "auto";
      const protocol = pMode === "local_http" ? "http" : pMode === "local_socks" ? "socks5" : "auto";
      const res = await api("/api/psiphon/probe", {
        method: "POST",
        body: JSON.stringify({ host, port, protocol, auto_enable: true }),
      });
      const p = res.probe || {};
      const rec = $("psiphonRecText");
      if (p.ok) {
        if ($("psiphonEnabled")) $("psiphonEnabled").checked = true;
        if ($("psiphonMode")) $("psiphonMode").value = p.protocol === "http" ? "local_http" : "local_socks";
        if ($("auditHop2Port")) $("auditHop2Port").value = p.port || port;
        updatePsiphonBadges(`204 OK · ${p.http_204_ms}ms · ${p.exit_loc || "?"}`, "badge ok");
        if (rec) {
          rec.hidden = false;
          rec.textContent = `Exit IP: ${p.exit_ip || "unknown"} (${p.exit_loc || "?"}) · ${p.detail}`;
        }
        await generateMixed(false);
        await refreshVpnStatus();
        toast(`Psiphon 204 OK (${p.http_204_ms}ms, ${p.protocol || "socks5"}) ✓`);
      } else {
        updatePsiphonBadges("Offline", "badge err");
        if (rec) { rec.hidden = false; rec.textContent = p.detail || "Psiphon unreachable"; }
        toast(p.detail || "Psiphon unreachable", true);
      }
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Psiphon probe failed");
    }
  }

  async function startPsiphonBridge() {
    setStatus("busy", "Starting Psiphon Bridge…");
    try {
      const region = $("psiphonRegion") ? $("psiphonRegion").value : "DE";
      const port = $("psiphonPort") ? (parseInt($("psiphonPort").value, 10) || 1080) : 1080;
      const res = await api("/api/psiphon/start", {
        method: "POST",
        body: JSON.stringify({ region, port }),
      });
      const st = res.status || {};
      if ($("psiphonHost") && st.host) $("psiphonHost").value = st.host;
      if ($("psiphonPort") && st.port) $("psiphonPort").value = st.port;
      if ($("psiphonEnabled")) $("psiphonEnabled").checked = true;
      if ($("psiphonStopBtn")) $("psiphonStopBtn").hidden = false;
      if ($("vpnPsiphonStopBtn")) $("vpnPsiphonStopBtn").hidden = false;
      updatePsiphonBadges(`Running :${st.port} (${st.kind || "psiphon"})`, "badge ok");
      await generateMixed(false);
      await refreshVpnStatus();
      toast(st.detail || "Psiphon Bridge Started ✓");
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Psiphon start failed");
    }
  }

  async function stopPsiphonBridge() {
    try {
      await api("/api/psiphon/stop", { method: "POST", body: "{}" });
      if ($("psiphonStopBtn")) $("psiphonStopBtn").hidden = true;
      if ($("vpnPsiphonStopBtn")) $("vpnPsiphonStopBtn").hidden = true;
      updatePsiphonBadges("Stopped", "badge warn");
      toast("Psiphon Bridge stopped");
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function runLatency() {
    setStatus("busy", "Precision Pinging…");
    $("runLatencyBtn").disabled = true;
    $("pinTop3Btn").hidden = true;
    try {
      const probeMode = $("latProbeMode") ? $("latProbeMode").value : "precision";
      const testUrl = $("latTestUrl") ? $("latTestUrl").value.trim() : "";
      const res = await api("/api/latency/test", {
        method: "POST",
        body: JSON.stringify({
          masque_settings: collectMasqueSettings(),
          probe_mode: probeMode,
          test_url: testUrl || null,
          include_psiphon: $("psiphonEnabled") ? $("psiphonEnabled").checked : false,
          ...getProbeModeFlags(),
        }),
      });
      renderLatencyRows(res.results);
      if (res.connectivity) renderConnectivity204(res.connectivity);
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Ping failed");
    } finally {
      $("runLatencyBtn").disabled = false;
    }
  }

  async function runMasqueScan() {
    const count = parseInt($("scanCountSelect")?.value || "96", 10) || 96;
    const mode = $("mMode") ? $("mMode").value : "h2";
    const sni = $("mSni") ? $("mSni").value : "consumer-masque.cloudflareclient.com";
    setStatus("busy", `Deep scanning ${count} Cloudflare IPs…`);
    $("runScanBtn").disabled = true;
    try {
      const res = await api("/api/masque/scan", {
        method: "POST",
        body: JSON.stringify({
          include_v6: $("mWithV6") ? $("mWithV6").checked : false,
          mode,
          count,
          sni,
          white_ports_only: true,
          ...getProbeModeFlags(),
        }),
      });
      state.lastScanResults = (res.results || []).filter((r) => r.ok);
      renderLatencyRows(res.results);
      $("pinTop3Btn").hidden = state.lastScanResults.length === 0;
      if ($("scanSummaryStrip")) {
        $("scanSummaryStrip").hidden = false;
        if ($("scanSumTotal")) $("scanSumTotal").textContent = String(res.scanned_total ?? (res.results || []).length);
        if ($("scanSumStage1")) $("scanSumStage1").textContent = String(res.stage1_passed ?? state.lastScanResults.length);
        if ($("scanSumClean")) $("scanSumClean").textContent = String(res.clean_found ?? state.lastScanResults.length);
        if ($("scanSumBest")) {
          $("scanSumBest").textContent = res.best_ip
            ? `${res.best_ip}:${res.best_port || 443} (${res.best_score || 0}/100)`
            : "None";
        }
      }
      toast(`Verified ${state.lastScanResults.length} clean MASQUE IPs`);
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Scan failed");
    } finally {
      $("runScanBtn").disabled = false;
    }
  }

  async function runTrace() {
    setStatus("busy", "Tracing…");
    try {
      const tr = await api("/api/network/trace");
      $("traceResultCard").hidden = false;
      $("traceStatusBadge").textContent = `${tr.latency_ms || 0} ms · WARP=${tr.warp || "off"}`;
      $("traceBody").innerHTML = [
        ["IP", tr.ip],
        ["Country", tr.loc],
        ["Colo", tr.colo],
        ["WARP", tr.warp],
        ["HTTP", tr.http],
        ["TLS", tr.tls],
      ]
        .map(([k, v]) => `<div><span class="muted small">${esc(k)}:</span> <strong class="mono">${esc(v || "—")}</strong></div>`)
        .join("");
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Trace failed");
    }
  }

  async function runDeepCheck() {
    setStatus("busy", "Running Deep ISP Check…");
    if ($("runDeepCheckBtn")) $("runDeepCheckBtn").disabled = true;
    try {
      const r = await api("/api/network/deep-check", { method: "POST", body: "{}" });
      $("deepCheckCard").hidden = false;
      const quicText = r.udp_quic_open ? "QUIC Open ✓" : "QUIC Blocked";
      const gText = r.google_direct_ok ? "Google OK" : "Google Restricted";
      $("deepCheckBadge").textContent = `${quicText} · ${gText}`;
      $("deepCheckBadge").className = "badge" + (r.udp_quic_open && r.google_direct_ok ? "" : " warn");
      $("deepCheckProbes").innerHTML = (r.probes || []).map((p) => {
        const cls = p.ok ? "good" : "bad";
        const ms = p.latency_ms ? `${p.latency_ms} ms` : (p.detail || "failed");
        const tls = p.tls_verified ? `<span class="tls-badge">TLS ✓</span>` : "";
        return `<div class="deep-probe-card">
          <div class="row" style="justify-content:space-between">
            <strong>${esc(p.name)}${tls}</strong>
            <span class="lat-ms ${cls}">${esc(ms)}</span>
          </div>
          <div class="muted small mono">${esc(p.target)}</div>
          <div class="muted small">${esc(p.detail || "")}</div>
        </div>`;
      }).join("");
      $("deepCheckRec").textContent = r.recommendation || "";
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Deep check failed");
    } finally {
      if ($("runDeepCheckBtn")) $("runDeepCheckBtn").disabled = false;
    }
  }

  async function runAutoOptimize() {
    setStatus("busy", "Probing ISP & optimizing…");
    if ($("autoOptimizeBtn")) $("autoOptimizeBtn").disabled = true;
    try {
      const res = await api("/api/network/auto-optimize", { method: "POST", body: "{}" });
      if (res.recommended_settings) {
        applyMixedSettingsToUI(res.recommended_settings);
      }
      await generateMixed();
      toast(res.summary || "Auto-Optimized for your ISP ✓");
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Auto-optimize failed");
    } finally {
      if ($("autoOptimizeBtn")) $("autoOptimizeBtn").disabled = false;
    }
  }

  async function loadSnapshots() {
    try {
      const res = await api("/api/snapshots");
      state.snapshots = res.snapshots || [];
      renderSnapshots();
    } catch (_) {}
  }

  function renderSnapshots() {
    const box = $("snapshotsList");
    const badge = $("snapshotsCountBadge");
    if (badge) badge.textContent = String(state.snapshots.length);
    if (!box) return;
    if (!state.snapshots.length) {
      box.innerHTML = `<p class="muted small">No snapshots recorded yet. Generate a config to record one.</p>`;
      return;
    }
    box.innerHTML = state.snapshots.map((s) => {
      const ts = String(s.created_at || "").replace("T", " ").slice(0, 19);
      const h = (s.content_hash || "").slice(0, 8);
      return `<div class="snapshot-row">
        <div>
          <strong class="mono">#${esc(h)}</strong>
          <span class="badge">${esc(s.format)}</span>
          <span class="badge">Score ${esc(s.score)}/100</span>
          <span class="muted small mono">${esc(ts)}</span>
          <div class="muted small">${esc(s.summary || "")}</div>
        </div>
        <div class="row">
          <button class="btn sm" data-snap-diff="${esc(s.id)}" type="button">⇄ Diff</button>
          <button class="btn sm primary" data-snap-restore="${esc(s.id)}" type="button">↩ Restore</button>
          <button class="btn sm" data-snap-del="${esc(s.id)}" type="button">✕</button>
        </div>
      </div>`;
    }).join("");
    box.querySelectorAll("[data-snap-restore]").forEach((b) => {
      b.addEventListener("click", async () => {
        const res = await api(`/api/snapshots/${encodeURIComponent(b.dataset.snapRestore)}/restore`, { method: "POST", body: "{}" });
        if (res.snapshot && res.snapshot.settings) {
          applyMixedSettingsToUI(res.snapshot.settings);
          await generateMixed();
          toast("Snapshot restored ✓");
        }
      });
    });
    box.querySelectorAll("[data-snap-diff]").forEach((b) => {
      b.addEventListener("click", () => {
        const snap = state.snapshots.find((x) => x.id === b.dataset.snapDiff);
        if (!snap) return;
        state.prevMixText = snap.preview || "";
        state.showDiff = true;
        if ($("mixDiffBtn")) $("mixDiffBtn").classList.add("primary");
        renderDiffView();
      });
    });
    box.querySelectorAll("[data-snap-del]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api(`/api/snapshots/${encodeURIComponent(b.dataset.snapDel)}`, { method: "DELETE" });
        await loadSnapshots();
      });
    });
  }

  async function verifySubLive(mode, format, identityId) {
    setStatus("busy", "Verifying subscription…");
    try {
      const res = await api("/api/sub/verify", {
        method: "POST",
        body: JSON.stringify({ mode, format, identity_id: identityId }),
      });
      setStatus("ok", t("ready"));
      openResultModal({
        title: state.lang === "en"
          ? `Live Subscription Test (${res.resolved_format}) — HTTP ${res.status}`
          : `تست زنده ساب (${res.resolved_format}) — HTTP ${res.status}`,
        summary: state.lang === "en"
          ? `${res.server_count} server(s) · ${res.byte_len.toLocaleString()} bytes · ${res.ok ? "Valid & populated ✓" : "Empty!"}`
          : `${res.server_count} سرور · ${res.byte_len.toLocaleString()} بایت · خروجی ${res.ok ? "پُر و معتبر ✓" : "خالی!"}`,
        filename: `verified-sub-${res.resolved_format}.${res.resolved_format === "clash" ? "yaml" : res.resolved_format.includes("links") ? "txt" : "json"}`,
        text: res.preview || "",
        links: res.server_links || [],
      });
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Sub verify failed");
    }
  }

  async function loadIdentities() {
    try {
      const res = await api("/api/identities");
      state.identities = res.identities || [];
      renderIdentities();
    } catch (_) {}
  }

  function renderIdentities() {
    const box = $("identitiesList");
    if (!box) return;
    if (!state.identities.length) {
      box.innerHTML = `<div class="card"><p class="muted">${state.lang === "en" ? "No user profiles yet. Create one above to get a dedicated subscription URL and compiled server list." : "هنوز هویتی ساخته نشده است. از فرم بالا یک هویت بسازید تا لینک اشتراک اختصاصی و لیست سرورهای کامپایل‌شده را دریافت کنید."}</p></div>`;
      return;
    }
    const origin = baseOrigin();
    box.innerHTML = state.identities.map((u, idx) => {
      const subBase = `${origin}/u/${encodeURIComponent(u.slug)}?token=${encodeURIComponent(u.token)}`;
      const compiledCnt = (u.compiled_servers || []).length;
      const lastComp = u.last_compiled_at ? u.last_compiled_at.replace("T", " ").slice(0, 19) : "never";
      const statusBadge = u.enabled ? `<span class="badge">Active ✓</span>` : `<span class="badge err">Disabled</span>`;
      return `<div class="identity-card ${u.enabled ? "" : "disabled"}" data-uidx="${idx}">
        <div class="card-head-row">
          <div class="row">
            <strong style="font-size:15px">👤 ${esc(u.name)}</strong>
            ${statusBadge}
            <span class="badge">${compiledCnt} servers</span>
            <span class="badge mono">hits: ${u.sub_hits || 0}</span>
            ${u.note ? `<span class="muted small">(${esc(u.note)})</span>` : ""}
          </div>
          <div class="row">
            <button class="btn sm primary" data-icompile="${esc(u.id)}" type="button">${state.lang === "en" ? "⚡ Recompile" : "⚡ کامپایل مجدد"}</button>
            <button class="btn sm" data-isyncmix="${esc(u.id)}" type="button">${state.lang === "en" ? "📥 Apply Current Mix" : "📥 اعمال تنظیمات فعلی"}</button>
            <button class="btn sm" data-irotate="${esc(u.id)}" type="button">${state.lang === "en" ? "🔄 Rotate Token" : "🔄 چرخش توکن"}</button>
            <button class="btn sm" data-itoggle="${esc(u.id)}" type="button">${state.lang === "en" ? (u.enabled ? "⏸️ Disable" : "▶️ Enable") : (u.enabled ? "⏸️ غیرفعال" : "▶️ فعال")}</button>
            <button class="btn sm" data-idel="${esc(u.id)}" type="button">🗑️</button>
          </div>
        </div>
        <div class="copy-row">
          <select class="id-fmt-sel" data-ifmt="${idx}" style="max-width:175px">
            <option value="auto">Auto-Detect</option>
            <option value="clash">Clash YAML</option>
            <option value="singbox">Hiddify JSON</option>
            <option value="singbox_std">sing-box Std</option>
            <option value="links_std_b64">v2rayNG / Happ (Base64)</option>
            <option value="links_b64">MahsaNG / Full (Base64)</option>
            <option value="links">Raw Links</option>
          </select>
          <input type="text" class="mono ltr id-sub-inp" data-isubinp="${idx}" readonly value="${esc(subBase + "&format=auto")}">
          <button class="btn sm" data-icopysub="${idx}" type="button">${state.lang === "en" ? "Copy Sub" : "کپی ساب"}</button>
          <button class="btn sm" data-iqr="${idx}" type="button">QR</button>
          <button class="btn sm" data-iverify="${esc(u.id)}" data-vidx="${idx}" type="button">${state.lang === "en" ? "🧪 Verify" : "🧪 تست زنده"}</button>
          <button class="btn sm primary" data-idl="${idx}" type="button">${state.lang === "en" ? "⬇️ Download" : "⬇️ دانلود فایل"}</button>
        </div>
        <div class="muted small mono">slug: ${esc(u.slug)} · compiled: ${esc(lastComp)}${u.expires_at ? ` · expires: ${esc(u.expires_at.slice(0, 10))}` : ""}${u.last_accessed_at ? ` · last hit: ${esc(u.last_accessed_at.replace("T", " ").slice(0, 19))}` : ""}${u.last_client_ua ? ` (${esc(u.last_client_ua)})` : ""}</div>
        <details>
          <summary class="muted small" style="cursor:pointer">${state.lang === "en" ? `🔗 View ${compiledCnt} compiled server link(s)` : `🔗 مشاهده ${compiledCnt} لینک سرور کامپایل‌شده این کاربر`}</summary>
          <div class="server-links-box" id="idLinks_${idx}" style="margin-top:8px"></div>
        </details>
      </div>`;
    }).join("");

    state.identities.forEach((u, idx) => {
      renderServerLinksBox($(`idLinks_${idx}`), u.compiled_servers || []);
    });

    box.querySelectorAll(".id-fmt-sel").forEach((sel) => {
      sel.addEventListener("change", () => {
        const i = +sel.dataset.ifmt;
        const u = state.identities[i];
        const inp = box.querySelector(`[data-isubinp="${i}"]`);
        if (u && inp) {
          inp.value = `${origin}/u/${encodeURIComponent(u.slug)}?token=${encodeURIComponent(u.token)}&format=${encodeURIComponent(sel.value)}`;
        }
      });
    });
    box.querySelectorAll("[data-icopysub]").forEach((b) => {
      b.addEventListener("click", () => {
        const inp = box.querySelector(`[data-isubinp="${b.dataset.icopysub}"]`);
        if (inp) copyText(inp.value);
      });
    });
    box.querySelectorAll("[data-iqr]").forEach((b) => {
      b.addEventListener("click", () => {
        const i = +b.dataset.iqr;
        const inp = box.querySelector(`[data-isubinp="${i}"]`);
        const u = state.identities[i];
        if (inp && u) openNodeModal(`User Sub: ${u.name}`, inp.value);
      });
    });
    box.querySelectorAll("[data-iverify]").forEach((b) => {
      b.addEventListener("click", () => {
        const sel = box.querySelector(`[data-ifmt="${b.dataset.vidx}"]`);
        verifySubLive("mixed", sel ? sel.value : "auto", b.dataset.iverify);
      });
    });
    box.querySelectorAll("[data-idl]").forEach((b) => {
      b.addEventListener("click", async () => {
        const i = +b.dataset.idl;
        const u = state.identities[i];
        const sel = box.querySelector(`[data-ifmt="${i}"]`);
        const fmt = sel ? (sel.value === "auto" ? "clash" : sel.value) : "clash";
        const url = `/u/${encodeURIComponent(u.slug)}/download?token=${encodeURIComponent(u.token)}&format=${encodeURIComponent(fmt)}`;
        const r = await fetch(url);
        if (!r.ok) {
          toast(`Download failed (HTTP ${r.status})`, true);
          return;
        }
        const txt = await r.text();
        const ext = fmt === "clash" ? "yaml" : fmt.includes("links") ? "txt" : "json";
        instantDownload(`${u.slug}-${fmt}.${ext}`, txt);
      });
    });
    box.querySelectorAll("[data-icompile]").forEach((b) => {
      b.addEventListener("click", async () => {
        const res = await api(`/api/identities/${encodeURIComponent(b.dataset.icompile)}/compile`, { method: "POST", body: "{}" });
        await loadIdentities();
        toast(`Recompiled ${res.identity.name}: ${(res.server_links || []).length} servers ✓`);
        const hasClash = !!(res.identity.compiled_clash && res.identity.compiled_clash.trim());
        openResultModal({
          title: state.lang === "en" ? `Compiled servers for ${res.identity.name} ✓` : `سرورهای ${res.identity.name} کامپایل شدند ✓`,
          summary: state.lang === "en" ? `${(res.server_links || []).length} server(s) ready to share` : `${(res.server_links || []).length} سرور آماده اشتراک‌گذاری`,
          filename: hasClash ? `${res.identity.slug}-clash.yaml` : `${res.identity.slug}-links.txt`,
          text: res.identity.compiled_clash || res.identity.compiled_links || "",
          links: res.server_links || [],
        });
      });
    });
    box.querySelectorAll("[data-isyncmix]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api(`/api/identities/${encodeURIComponent(b.dataset.isyncmix)}/update`, {
          method: "POST",
          body: JSON.stringify({ mixed_settings: collectMixedSettings() }),
        });
        const res = await api(`/api/identities/${encodeURIComponent(b.dataset.isyncmix)}/compile`, { method: "POST", body: "{}" });
        await loadIdentities();
        toast(`Applied current Mixed settings to ${res.identity.name} ✓`);
      });
    });
    box.querySelectorAll("[data-irotate]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api(`/api/identities/${encodeURIComponent(b.dataset.irotate)}/rotate-token`, { method: "POST", body: "{}" });
        await loadIdentities();
        toast("Token rotated ✓");
      });
    });
    box.querySelectorAll("[data-itoggle]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api(`/api/identities/${encodeURIComponent(b.dataset.itoggle)}/toggle`, { method: "POST", body: "{}" });
        await loadIdentities();
      });
    });
    box.querySelectorAll("[data-idel]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api(`/api/identities/${encodeURIComponent(b.dataset.idel)}`, { method: "DELETE" });
        await loadIdentities();
        toast("Identity deleted");
      });
    });
  }

  async function createIdentity() {
    const name = ($("idNewName") ? $("idNewName").value : "").trim();
    if (!name) {
      toast(state.lang === "en" ? "Please enter a user name" : "نام کاربر را وارد کنید", true);
      return;
    }
    const btn = $("idCreateBtn");
    if (btn) btn.disabled = true;
    setStatus("busy", "Creating & compiling identity…");
    try {
      const res = await api("/api/identities", {
        method: "POST",
        body: JSON.stringify({
          name,
          note: ($("idNewNote") ? $("idNewNote").value : "").trim(),
          expires_days: parseInt($("idNewExpDays") ? $("idNewExpDays").value : "0", 10) || 0,
          register_new_key: $("idNewKeyChk") ? $("idNewKeyChk").checked : false,
          mixed_settings: ($("idUseCurrentMixedChk") && $("idUseCurrentMixedChk").checked) ? collectMixedSettings() : null,
        }),
      });
      if ($("idNewName")) $("idNewName").value = "";
      if ($("idNewNote")) $("idNewNote").value = "";
      await Promise.all([loadIdentities(), loadVault()]);
      setStatus("ok", t("ready"));
      toast(state.lang === "en"
        ? `Profile '${res.identity.name}' created with ${(res.identity.compiled_servers || []).length} server(s) ✓`
        : `هویت '${res.identity.name}' با ${(res.identity.compiled_servers || []).length} سرور ساخته شد ✓`);
      openResultModal({
        title: state.lang === "en" ? `Profile '${res.identity.name}' created & compiled ✓` : `هویت '${res.identity.name}' ساخته و کامپایل شد ✓`,
        summary: state.lang === "en"
          ? `Dedicated subscription link and ${(res.identity.compiled_servers || []).length} server(s) are ready.`
          : `لینک ساب اختصاصی و ${(res.identity.compiled_servers || []).length} سرور آماده استفاده است.`,
        filename: `${res.identity.slug}-clash.yaml`,
        text: res.identity.compiled_clash || res.identity.compiled_links || "",
        links: res.identity.compiled_servers || [],
      });
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Identity creation failed");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function exportLatCsv() {
    const rows = state.lastLatencyResults || [];
    if (!rows.length) return;
    const header = [
      "name", "source", "transport", "protocol", "host", "port", "ok",
      "grade", "latency_ms", "real_delay_ms", "min_ms", "p95_ms", "jitter_ms", "loss_pct",
      "http_status", "probe_method", "error"
    ];
    const csvEsc = (v) => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
    const lines = [header.join(",")].concat(
      rows.map((r) => [
        r.name, r.source, r.transport, r.protocol, r.host, r.port, r.ok,
        r.grade ?? "", r.latency_ms ?? "", r.real_delay_ms ?? "", r.min_ms ?? "",
        r.p95_ms ?? "", r.jitter_ms ?? "", r.loss_pct ?? "",
        r.http_status ?? "", r.probe_method ?? "", r.error ?? ""
      ].map(csvEsc).join(","))
    );
    await saveNative("echelon-latency.csv", lines.join("\n"));
  }

  async function detectCores() {
    try {
      const res = await api("/api/core/detect");
      const box = $("sDetectedCores");
      if (!box) return;
      const cores = res.cores || [];
      if (!cores.length) {
        box.textContent = "No external binaries found (mihomo / sing-box / xray).";
      } else {
        box.innerHTML = cores.map((c) => `✓ <strong>${esc(c.kind)}</strong> (${esc(c.version || "detected")}) — <span class="mono">${esc(c.path)}</span>`).join("<br>");
      }
    } catch (_) {}
  }

  async function runLiveTunnelTest() {
    if (!state.mixOut || !state.mixOut.text) {
      toast(state.lang === "en" ? "Generate a configuration first" : "ابتدا کانفیگ را بسازید", true);
      return;
    }
    const fmt = $("mixFormat") ? $("mixFormat").value : "clash";
    const btn = $("mixLiveTestBtn");
    const box = $("mixLiveTestResult");
    if (btn) btn.disabled = true;
    setStatus("busy", "Testing live tunnel 204…");
    try {
      const res = await api("/api/core/live-test", {
        method: "POST",
        body: JSON.stringify({ format: fmt, content: state.mixOut.text }),
      });
      if (box) {
        box.hidden = false;
        box.className = "val-details" + (res.ok ? " ok-banner" : "");
        const warpMeta = res.warp ? ` · WARP=${res.warp}${res.colo ? ` (${res.colo})` : ""}` : "";
        const exitMeta = res.exit_ip ? ` · Exit IP: ${res.exit_ip} (${res.exit_loc || "?"})` : "";
        box.textContent = `${res.ok ? "✓" : "✕"} [${res.core || fmt}] ${res.detail || ""}${warpMeta}${exitMeta}`;
      }
      toast(res.detail || (res.ok ? "Live Tunnel OK ✓" : "Live Tunnel Failed"), !res.ok);
      setStatus(res.ok ? "ok" : "warn", res.ok ? t("ready") : "Tunnel Failed");
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Live test failed");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function verifyCurrentOutputWithCore() {
    if (!state.mixOut || !state.mixOut.text) {
      toast("Generate a config first", true);
      return;
    }
    const format = $("mixFormat") ? $("mixFormat").value : "clash";
    setStatus("busy", "Verifying with core binary…");
    try {
      const res = await api("/api/core/verify", {
        method: "POST",
        body: JSON.stringify({ format, content: state.mixOut.text }),
      });
      if (!res.available) {
        toast(`No local binary found for ${format} (configure folder in Settings)`, true);
      } else if (res.ok) {
        toast(`${res.kind} verified OK ✓ (${res.version || "ready"})`);
      } else {
        toast(`${res.kind} error (exit ${res.exit_code}): ${(res.stderr || res.stdout || "").slice(0, 140)}`, true);
      }
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Core verify failed");
    }
  }

  async function loadCustomNodes() {
    const res = await api("/api/custom");
    state.customNodes = res.nodes || [];
    const activeCount = state.customNodes.filter((n) => n.enabled !== false).length;
    $("kpiCustomVal").textContent = `${activeCount}/${state.customNodes.length}`;
    $("customNodesList").innerHTML = state.customNodes
      .map((n) => `<div class="sub-item">
        <div class="row">
          <input type="checkbox" class="c-toggle" data-cid="${esc(n.id)}" ${n.enabled !== false ? "checked" : ""}>
          <div><strong>${esc(n.name)}</strong> <span class="muted small mono">${esc(n.protocol)} · ${esc(n.host)}:${esc(n.port)}</span></div>
        </div>
        <div class="row" style="gap:6px">
          <button class="btn sm primary" data-cvpn="${esc(n.name)}" type="button" title="Connect in VPN">⚡ VPN</button>
          <button class="btn sm" data-del-custom="${esc(n.id)}" type="button">✕</button>
        </div>
      </div>`)
      .join("");
    $("customNodesList").querySelectorAll(".c-toggle").forEach((cb) => {
      cb.addEventListener("change", async () => {
        await api("/api/custom/" + cb.dataset.cid + "/toggle", { method: "POST", body: "{}" });
        await loadCustomNodes();
      });
    });
    $("customNodesList").querySelectorAll("[data-cvpn]").forEach((b) => {
      b.addEventListener("click", () => connectServerInVpn(`Custom | ${b.dataset.cvpn}`));
    });
    $("customNodesList").querySelectorAll("[data-del-custom]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api("/api/custom/" + b.dataset.delCustom, { method: "DELETE" });
        await loadCustomNodes();
      });
    });
    if (typeof refreshVpnStatus === "function" && state.settings) refreshVpnStatus();
  }

  async function loadDiagnostics() {
    const res = await api("/api/diagnostics");
    $("auditLogList").innerHTML = (res.audit_logs || [])
      .slice(0, 40)
      .map((a) => `<div class="audit-item"><div><strong>[${esc(a.event_type)}]</strong> ${esc(a.summary)}</div><span class="muted small mono">${a.duration_ms != null ? esc(a.duration_ms) + "ms" : ""}</span></div>`)
      .join("");
    const chain = res.audit_chain;
    if (chain && $("auditChainBadge")) {
      $("auditChainBadge").textContent = chain.valid
        ? `Chain Verified ✓ (${chain.verified_entries})`
        : `TAMPERED ✗`;
      $("auditChainBadge").className = "badge" + (chain.valid ? "" : " err");
    }
    const sh = res.storage_health;
    if (sh && $("r7DpapiHealthBadge")) {
      const hasErr = (sh.dpapi_decrypt_failures || []).length > 0;
      $("r7DpapiHealthBadge").textContent = hasErr
        ? `DPAPI Err (${sh.dpapi_decrypt_failures.length})`
        : (sh.dpapi_available ? "DPAPI Healthy ✓" : "DPAPI N/A");
      $("r7DpapiHealthBadge").className = "badge" + (hasErr ? " err" : "");
    }
    const m = res.metrics;
    if (m && $("r7MetricsStrip")) {
      const kpis = [
        ["HTTP Requests", m.http_requests ?? 0],
        ["Subs Served", m.sub_served ?? 0],
        ["ETag 304 Hits", m.sub_304_hits ?? 0],
        ["Auth Failures", m.auth_failures ?? 0],
        ["Configs Built", m.configs_generated ?? 0],
        ["Avg Build (ms)", m.avg_config_gen_ms ?? 0],
      ];
      $("r7MetricsStrip").innerHTML = kpis
        .map(([lbl, val]) => `<div class="kpi-card"><span class="kpi-lbl">${esc(lbl)}</span><strong class="kpi-val mono">${esc(val)}</strong></div>`)
        .join("");
    }
  }

  async function runR7SelfTest() {
    const btn = $("runSelfTestBtn");
    const box = $("selfTestResults");
    if (btn) btn.disabled = true;
    setStatus("busy", "Running R7 Self-Test…");
    try {
      const res = await api("/api/selftest", { method: "POST", body: "{}" });
      if (box) {
        box.hidden = false;
        box.innerHTML = (res.items || [])
          .map((it) => `<span class="check-pill ${it.passed ? "pass" : "fail"}" title="${esc(it.detail)} (${it.duration_ms}ms)">${it.passed ? "✓" : "✕"} ${esc(it.name)}</span>`)
          .join("");
      }
      await loadDiagnostics();
      toast(`R7 Self-Test: ${res.passed}/${(res.items || []).length} passed (${res.duration_ms}ms)`, !res.ok);
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Self-test error");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function setOs(os) {
    state.os = os;
    $("mOsTabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.os === os));
    const clients = OS_CLIENTS[os] || OS_CLIENTS.android;
    $("mClientTabs").innerHTML = clients.map(([id, lbl]) => `<button type="button" data-client="${esc(id)}">${esc(lbl)}</button>`).join("");
    $("mClientTabs").querySelectorAll("button").forEach((b) => {
      b.addEventListener("click", () => setClient(b.dataset.client));
    });
    setClient(clients[0][0]);
  }

  function setClient(c) {
    state.client = c;
    $("mClientTabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.client === c));
    const info = (OS_CLIENTS[state.os] || []).find((x) => x[0] === c);
    $("mClientHint").textContent = info ? info[2] : "";
    generateMasque().catch(() => {});
  }

  function populateSelects(meta) {
    const ep = $("mEndpoint");
    ep.innerHTML = `
      <optgroup label="Combined / Range">
        <option value="all3" selected>Combined | IPv4 Official only (Recommended)</option>
        <option value="rnd4">Range | 162.159.198.0/24 (IPv4)</option>
        <option value="rnd6">Range | 2606:4700:103::/64 (IPv6)</option>
        <option value="rnd">Range | IPv4 + IPv6</option>
        <option value="all">Combined | IPv4 + IPv6</option>
        <option value="all6">Combined | IPv6 only</option>
        <option value="all2">Combined | IPv4 + Backup</option>
        <option value="zerotrust">Combined | ZeroTrust</option>
      </optgroup>
      <optgroup label="Single Endpoints">
        ${(meta.singles || []).map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("")}
      </optgroup>
    `;
    $("mPort").innerHTML = `<option value="white">White HTTPS (443 / 8443 / 4443)</option>` +
      `<option value="random" selected>All verified ports (random)</option>` +
      (meta.ports || []).map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join("");
    const cat = Array.isArray(meta.sni_catalog) ? meta.sni_catalog : [];
    if (cat.length) {
      const grp = (tier, lbl) => {
        const items = cat.filter((x) => x.tier === tier);
        return items.length ? `<optgroup label="${esc(lbl)}">${items.map((x) => `<option value="${esc(x.domain)}">${esc(x.label)}</option>`).join("")}</optgroup>` : "";
      };
      $("mSni").innerHTML =
        `<optgroup label="Auto-Rotate Whitelist">
          <option value="auto:whitelist">Auto-Rotate | Whitelist Mix (Official + Iran + Global)</option>
          <option value="auto:pattng_bypass">Auto-Rotate | Adaptive H2-Stealth SNIs (chatgpt / openai / grok / chess)</option>
          <option value="auto:iran_white">Auto-Rotate | Iran Whitelisted (Varzesh3 / Digikala / Shaparak)</option>
          <option value="auto:official">Auto-Rotate | Official Cloudflare MASQUE</option>
        </optgroup>` +
        grp("official", "Official Cloudflare MASQUE & Infrastructure") +
        grp("pattng_bypass", "Adaptive H2-Stealth Bypass (MASQUE H2)") +
        grp("iran_white", "Iran Whitelisted / Unfiltered Domains") +
        grp("global_white", "Global Whitelisted Tech & CDN") +
        `<optgroup label="Legacy"><option value="tgju.org">tgju.org (Legacy)</option></optgroup>`;
      $("mSni").value = "consumer-masque.cloudflareclient.com";
    } else {
      $("mSni").innerHTML = (meta.snis || []).map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");
    }
    const pattngList = Array.isArray(meta.pattng_bypass_snis) && meta.pattng_bypass_snis.length
      ? meta.pattng_bypass_snis
      : ["chatgpt.com", "openai.com", "ws.chatgpt.com", "grok.com", "chess.com", "cloudflareinsights.com", "github.com", "elsevier.com"];
    if ($("vpnPattngSniBar")) {
      $("vpnPattngSniBar").innerHTML = pattngList.map((sni) =>
        `<button type="button" class="pattng-sni-chip" data-psni="${esc(sni)}" title="Click to copy & apply SNI">${esc(sni)}</button>`
      ).join("");
      $("vpnPattngSniBar").querySelectorAll("[data-psni]").forEach((btn) => {
        btn.addEventListener("click", () => applyPattngPreset(btn.dataset.psni, "firefox"));
      });
    }
    if ($("mPattngSniQuick")) {
      const quickList = ["auto:pattng_bypass", ...pattngList.slice(0, 10)];
      $("mPattngSniQuick").innerHTML = quickList.map((sni) =>
        `<button type="button" class="pattng-sni-chip" data-msni="${esc(sni)}">${esc(sni === "auto:pattng_bypass" ? "auto:h2_stealth" : sni)}</button>`
      ).join("");
      $("mPattngSniQuick").querySelectorAll("[data-msni]").forEach((btn) => {
        btn.addEventListener("click", () => {
          if ($("mCustomSni")) $("mCustomSni").value = "";
          if ($("mSni")) $("mSni").value = btn.dataset.msni;
          if ($("mMode")) $("mMode").value = "h2";
          if ($("mFingerprint")) $("mFingerprint").value = "firefox";
          generateMasque().catch(() => {});
          toast(`Selected ${btn.dataset.msni} + H2 + Firefox ✓`);
        });
      });
    }
    $("mDns").innerHTML = (meta.dnses || []).map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");

    $("mManualApiLinks").innerHTML = (meta.apis || [])
      .map((u, i) => `<a class="btn sm" href="${esc(u)}" target="_blank" rel="noopener">API ${i + 1} ↗</a>`)
      .join("");

    $("clientsDirectoryBody").innerHTML = CLIENT_DOWNLOADS
      .map(([name, url]) => `<div class="client-dl"><strong>${esc(name)}</strong><a class="btn sm" href="${esc(url)}" target="_blank" rel="noopener">Download ↗</a></div>`)
      .join("");
  }

  function applyPreset(name) {
    if ($("mCustomSni")) $("mCustomSni").value = "";
    if ($("mSni")) $("mSni").value = "consumer-masque.cloudflareclient.com";
    if (name === "iran_anti") {
      $("mRegion").value = "ir";
      $("mMode").value = "h2";
      if ($("mPort")) $("mPort").value = "white";
      if ($("mSni")) $("mSni").value = "auto:iran_white";
      $("mFragment").checked = true;
      $("mL4").checked = false;
      $("mixIncMasque").checked = true;
      $("mixIncLantern").checked = true;
      $("mixChainMode").value = "masque_to_lantern";
      $("mixFormat").value = "clash";
      $("mixAdBlock").checked = true;
      $("mixRoutingMode").value = "bypass_local";
    } else if (name === "google_ag") {
      $("mMode").value = "h2";
      $("mixIncMasque").checked = true;
      $("mixIncLantern").checked = true;
      $("mixChainMode").value = "masque_to_lantern";
      $("mixFormat").value = "clash";
      if ($("exitEnabled")) $("exitEnabled").checked = true;
      if ($("exitViaMasque")) $("exitViaMasque").checked = true;
      if ($("exitSvcGoogle")) $("exitSvcGoogle").checked = true;
      if ($("exitSvcAntigravity")) $("exitSvcAntigravity").checked = true;
      if ($("exitSvcGemini")) $("exitSvcGemini").checked = true;
      if ($("strictExitDns")) $("strictExitDns").checked = true;
    } else if (name === "gaming") {
      $("mMode").value = "h3";
      $("mL4").checked = true;
      $("mFragment").checked = false;
      $("mixChainMode").value = "none";
      $("mixFormat").value = "clash";
    } else if (name === "mobile") {
      $("mMode").value = "h2";
      $("mL4").checked = false;
      $("mixIncMasque").checked = true;
      $("mixIncLantern").checked = true;
      $("mixChainMode").value = "masque_to_lantern";
      $("mixFormat").value = "singbox";
      $("mixAdBlock").checked = true;
    } else if (name === "privacy") {
      $("mMode").value = "h2";
      $("mixIncMasque").checked = true;
      $("mixIncLantern").checked = true;
      $("mixChainMode").value = "both";
      $("mixFormat").value = "clash";
      $("mixRoutingMode").value = "global";
      $("mixAdBlock").checked = true;
    }
    generateMixed();
  }

  function renderCustomRules() {
    const box = $("customRulesChips");
    if (!box) return;
    box.innerHTML = (state.customRules || [])
      .map((r, i) => `<span class="rule-chip ${r.enabled ? "" : "off"}">
        <input type="checkbox" data-rtoggle="${i}" ${r.enabled ? "checked" : ""}>
        <strong class="mono">${esc(r.match_type)}</strong>
        <span class="mono">${esc(r.value)}</span>
        <span>→</span>
        <span class="badge">${esc(r.action)}</span>
        <button class="btn sm" data-rdel="${i}" type="button" style="padding:1px 6px">✕</button>
      </span>`)
      .join("");
    box.querySelectorAll("[data-rtoggle]").forEach((cb) => {
      cb.addEventListener("change", () => {
        state.customRules[+cb.dataset.rtoggle].enabled = cb.checked;
        renderCustomRules();
        generateMixed();
      });
    });
    box.querySelectorAll("[data-rdel]").forEach((b) => {
      b.addEventListener("click", () => {
        state.customRules.splice(+b.dataset.rdel, 1);
        renderCustomRules();
        generateMixed();
      });
    });
  }

  function renderDiffView() {
    const box = $("mixDiffView");
    const pre = $("mixPreview");
    if (!box || !pre) return;
    box.hidden = !state.showDiff;
    pre.hidden = state.showDiff;
    if (!state.showDiff) return;
    if (!state.prevMixText) {
      box.innerHTML = `<span class="diff-ctx"># Generate once more after changing settings to see line-by-line diff.</span>`;
      return;
    }
    const a = state.prevMixText.split("\n").slice(0, 600);
    const b = (state.mixOut.text || "").split("\n").slice(0, 600);
    const n = a.length, m = b.length;
    // LCS DP table
    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        dp[i][j] = a[i] === b[j] ? 1 + dp[i + 1][j + 1] : Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
    const ops = [];
    let i = 0, j = 0, adds = 0, dels = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) {
        ops.push({ t: "ctx", l: a[i] });
        i++; j++;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        ops.push({ t: "del", l: a[i] });
        dels++; i++;
      } else {
        ops.push({ t: "add", l: b[j] });
        adds++; j++;
      }
    }
    while (i < n) { ops.push({ t: "del", l: a[i++] }); dels++; }
    while (j < m) { ops.push({ t: "add", l: b[j++] }); adds++; }

    if (adds === 0 && dels === 0) {
      box.innerHTML = `<span class="diff-ctx"># No differences between previous and current output.</span>`;
      return;
    }
    const hunks = [`<span class="diff-ctx"># LCS Diff: +${adds} / -${dels} lines</span>`];
    for (let k = 0; k < ops.length; k++) {
      const near = ops.slice(Math.max(0, k - 2), Math.min(ops.length, k + 3)).some((o) => o.t !== "ctx");
      if (!near) continue;
      const o = ops[k];
      if (o.t === "add") hunks.push(`<span class="diff-add">+ ${esc(o.l)}</span>`);
      else if (o.t === "del") hunks.push(`<span class="diff-del">- ${esc(o.l)}</span>`);
      else hunks.push(`<span class="diff-ctx">  ${esc(o.l)}</span>`);
    }
    box.innerHTML = hunks.slice(0, 450).join("");
  }

  async function runRouteSim(targets) {
    if (!targets || !targets.length) return;
    const res = await api("/api/route/simulate", {
      method: "POST",
      body: JSON.stringify({ targets, settings: collectMixedSettings() }),
    });
    const box = $("simResultsList");
    if (!box) return;
    box.hidden = false;
    box.innerHTML = (res.results || [])
      .map((r) => {
        const cls = r.action === "block" ? "err" : r.action === "direct" ? "warn" : "";
        return `<div class="sim-row">
          <div><strong class="mono">${esc(r.target)}</strong> <span class="muted small">(${esc(r.matched_rule)})</span></div>
          <div class="sim-hops">${esc((r.hop_path || []).join(" → "))}</div>
          <span class="badge ${cls}">${esc(r.outbound_label)}</span>
        </div>`;
      })
      .join("");
  }

  async function loadProfiles() {
    const res = await api("/api/profiles");
    state.profiles = res.profiles || [];
    const sel = $("profileSelect");
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = `<option value="">— Default Workspace —</option>` +
      state.profiles.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("");
    if (prev && state.profiles.some((p) => p.id === prev)) sel.value = prev;
  }

  function setBuilderProto(proto) {
    state.builderProto = proto;
    $("bProtoTabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.proto === proto));
    const isTuic = proto === "tuic";
    const isHy2 = proto === "hysteria2";
    const isHy1 = proto === "hysteria";
    const isAny = proto === "anytls";
    const isAwg = proto === "amneziawg";
    $("bUuidWrap").hidden = !isTuic;
    $("bHopWrap").hidden = !isHy2;
    $("bObfsWrap").hidden = !isHy2;
    $("bObfsPwWrap").hidden = isTuic || isAny || isAwg;
    $("bUpWrap").hidden = isTuic || isAny || isAwg;
    $("bDownWrap").hidden = isTuic || isAny || isAwg;
    $("bCcWrap").hidden = !isTuic;
    $("bUdpModeWrap").hidden = !isTuic;
    $("bFastOpenWrap").hidden = !isHy2;
    $("bZeroRttWrap").hidden = !isTuic;
    if ($("bFingerprintWrap")) $("bFingerprintWrap").hidden = !isAny;
    if ($("bAwgFields")) $("bAwgFields").hidden = !isAwg;
    if ($("bPassword")?.closest(".field")) $("bPassword").closest(".field").hidden = isAwg;
    $("bPassLbl").textContent = isHy1 ? "Auth String (auth)" : isAny ? "AnyTLS Password" : "Password / Auth";
    if ($("bProtoTabs")) updatePillGlide($("bProtoTabs"));
  }

  function collectBuilderSpec() {
    return {
      protocol: state.builderProto,
      name: $("bName").value.trim(),
      host: $("bHost").value.trim(),
      port: parseInt($("bPort").value, 10) || 443,
      port_hopping: $("bHop").value.trim(),
      hop_interval: 30,
      password: $("bPassword").value,
      uuid: $("bUuid").value.trim(),
      obfs: $("bObfs").value,
      obfs_password: $("bObfsPw").value,
      sni: $("bSni").value.trim(),
      alpn: $("bAlpn").value.trim(),
      up_mbps: parseInt($("bUp").value, 10) || 50,
      down_mbps: parseInt($("bDown").value, 10) || 100,
      insecure: $("bInsecure").checked,
      fast_open: $("bFastOpen").checked,
      congestion_control: $("bCc").value,
      udp_relay_mode: $("bUdpMode").value,
      zero_rtt: $("bZeroRtt").checked,
      fingerprint: $("bFingerprint") ? $("bFingerprint").value : "chrome",
      private_key: $("bAwgPrivKey") ? $("bAwgPrivKey").value.trim() : "",
      public_key: $("bAwgPubKey") ? $("bAwgPubKey").value.trim() : "",
      local_address: $("bAwgAddr") ? ($("bAwgAddr").value.trim() || "10.8.1.2/32") : "10.8.1.2/32",
      mtu: $("bAwgMtu") ? (parseInt($("bAwgMtu").value, 10) || 1280) : 1280,
      awg_jc: $("bAwgJc") ? (parseInt($("bAwgJc").value, 10) || 5) : 5,
      awg_jmin: $("bAwgJmin") ? (parseInt($("bAwgJmin").value, 10) || 40) : 40,
      awg_jmax: $("bAwgJmax") ? (parseInt($("bAwgJmax").value, 10) || 70) : 70,
      awg_s1: $("bAwgS1") ? (parseInt($("bAwgS1").value, 10) || 30) : 30,
      awg_s2: $("bAwgS2") ? (parseInt($("bAwgS2").value, 10) || 40) : 40,
      awg_h1: $("bAwgH1") ? (parseInt($("bAwgH1").value, 10) || 104729) : 104729,
      awg_h2: $("bAwgH2") ? (parseInt($("bAwgH2").value, 10) || 209441) : 209441,
      awg_h3: $("bAwgH3") ? (parseInt($("bAwgH3").value, 10) || 314159) : 314159,
      awg_h4: $("bAwgH4") ? (parseInt($("bAwgH4").value, 10) || 418879) : 418879,
    };
  }

  function renderBuilderOutput() {
    if (!state.builderOut) return;
    const text = state.builderOut[state.builderOutKey] || "";
    $("bPreview").textContent = text;
    const v = state.builderOut.validation;
    $("bValidBadge").textContent = v && v.valid ? "Valid ✓" : "Errors";
    $("bValidBadge").className = "badge" + (v && v.valid ? "" : " err");
    renderQrSvg(state.builderOut.share_link || "", $("bQrBox"));
    if ($("bShareLinkBar") && $("bShareLinkInput")) {
      const sl = state.builderOut.share_link || "";
      $("bShareLinkBar").hidden = !sl;
      $("bShareLinkInput").value = sl;
    }
  }

  // Command Palette
  const COMMANDS = [
    ["Connect / Disconnect VPN", () => { switchTab("vpn"); setSubPane("vpnSubNav", "tab-vpn", "overview"); toggleVpnConnection(); }],
    ["Ping All VPN Servers", () => { switchTab("vpn"); setSubPane("vpnSubNav", "tab-vpn", "overview"); $("vpnPingAllBtn")?.click(); }],
    ["Sync VPN Server Pool", () => { switchTab("vpn"); syncVpnPool(true); }],
    ["Open Chains, Bypass & Regions", () => { switchTab("vpn"); setSubPane("vpnSubNav", "tab-vpn", "bypass"); }],
    ["Open Connections, Logs & Tuning", () => { switchTab("vpn"); setSubPane("vpnSubNav", "tab-vpn", "inspector"); }],
    ["Add Custom VPN Server", () => { switchTab("vpn"); setSubPane("vpnSubNav", "tab-vpn", "overview"); if ($("vpnQuickAddBox")) { $("vpnQuickAddBox").hidden = false; $("vpnQuickAddInput")?.focus(); } }],
    ["Generate Mixed Config (Ctrl+G)", () => generateMixed()],
    ["Auto-Optimize for My ISP", () => { switchTab("mixed"); runAutoOptimize(); }],
    ["Auto Setup: Key + Lantern + Mix", () => $("mixedQuickSetupBtn").click()],
    ["Open User Identities (Ctrl+3)", () => switchTab("identities")],
    ["Open UDP Protocol Builder (Ctrl+6)", () => switchTab("builder")],
    ["Run R7 System Self-Test", () => { switchTab("settings"); runR7SelfTest(); }],
    ["Test Google & Antigravity Route Suite", () => { switchTab("mixed"); setSubPane("mixedSubNav", "tab-mixed", "advanced"); $("simSuiteBtn").click(); }],
    ["Scan Cloudflare White SNIs & Ports", () => { switchTab("mixed"); runSniPortScan(); }],
    ["Deep Scan Clean Cloudflare MASQUE IPs", () => { switchTab("latency"); setSubPane("latencySubNav", "tab-latency", "scanner"); runMasqueScan(); }],
    ["Run 204 Connectivity Suite", () => { switchTab("latency"); setSubPane("latencySubNav", "tab-latency", "audit"); run204Suite(); }],
    ["Run Dual-Hop IP Leak Audit", () => { switchTab("latency"); setSubPane("latencySubNav", "tab-latency", "audit"); runIpLeakAudit(); }],
    ["Auto-Detect Psiphon Bridge", () => { switchTab("mixed"); setSubPane("mixedSubNav", "tab-mixed", "exit"); detectPsiphon(); }],
    ["Deep ISP / Google / QUIC Check", () => { switchTab("latency"); runDeepCheck(); }],
    ["Verify Current Config with Local Core", () => { switchTab("mixed"); verifyCurrentOutputWithCore(); }],
    ["Check My IP / Cloudflare WARP Trace", () => { switchTab("latency"); runTrace(); }],
    ["Register New MASQUE Key", () => $("mRegisterBtn").click()],
    ["Fetch Lantern Servers (Ctrl+R)", () => fetchLantern(true)],
    ["Run Latency Test (Ctrl+T)", () => { switchTab("latency"); runLatency(); }],
    ["Switch Language (FA / EN)", () => $("langToggleBtn").click()],
    ["Toggle Appearance (Liquid Glass / Static)", () => $("appearanceToggleBtn").click()],
    ["Cycle Theme (Dark / AMOLED / Light)", () => $("themeToggleBtn").click()],
  ];

  function openCmdPalette() {
    const modal = $("cmdModal");
    modal.hidden = false;
    openOriginAware(modal.querySelector(".modal-box"), lastMotionTrigger);
    $("cmdSearch").value = "";
    state.cmdIdx = 0;
    renderCmdList("");
    $("cmdSearch").focus();
  }
  function renderCmdList(q) {
    const filtered = COMMANDS.filter(([name]) => name.toLowerCase().includes(q.toLowerCase()));
    if (state.cmdIdx >= filtered.length) state.cmdIdx = 0;
    $("cmdList").innerHTML = filtered
      .map(([name], i) => `<button class="cmd-item ${i === state.cmdIdx ? "sel" : ""}" data-cmd="${i}" type="button">${esc(name)}</button>`)
      .join("");
    $("cmdList").querySelectorAll("[data-cmd]").forEach((b) => {
      b.addEventListener("click", () => {
        $("cmdModal").hidden = true;
        filtered[+b.dataset.cmd][1]();
      });
    });
    $("cmdList")._filtered = filtered;
    const selEl = $("cmdList").querySelector(".cmd-item.sel");
    if (selEl && typeof selEl.scrollIntoView === "function") selEl.scrollIntoView({ block: "nearest" });
  }

  // ── Built-In Native VPN Panel (Echelon) ──────────────────────────────────
  let vpnState = {
    mode: "system_proxy",
    routing_mode: "rule",
    core_engine: "mihomo",
    filter: "all",
    regionFilter: "all",
    chainPreset: "custom_2hop",
    sortByPing: false,
    pings: {},
    status: null,
    pollTimer: 0,
    lastServerSig: "",
    chainDirty: false,
    connections: [],
  };

  function fmtBytes(n) {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1073741824) return `${(v / 1048576).toFixed(2)} MB`;
    return `${(v / 1073741824).toFixed(2)} GB`;
  }

  function fmtUptime(secs) {
    const s = Math.max(0, Number(secs || 0) | 0);
    const h = String(Math.floor(s / 3600)).padStart(2, "0");
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
    const sec = String(s % 60).padStart(2, "0");
    return `${h}:${m}:${sec}`;
  }

  function drawTrafficSparkline(history) {
    const c = $("vpnTrafficCanvas");
    if (!c) return;
    const ctx = c.getContext("2d");
    if (!ctx) return;
    const w = c.width;
    const h = c.height;
    ctx.clearRect(0, 0, w, h);
    const pts = Array.isArray(history) && history.length ? history : [[0, 0]];
    const maxVal = Math.max(1024, ...pts.map((p) => Math.max(p[0] || 0, p[1] || 0)));

    const drawSeries = (idx, stroke, fill) => {
      ctx.beginPath();
      pts.forEach((p, i) => {
        const x = pts.length === 1 ? w : (i / (pts.length - 1)) * w;
        const y = h - 4 - ((p[idx] || 0) / maxVal) * (h - 10);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.lineTo(w, h);
      ctx.lineTo(0, h);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };

    drawSeries(0, "#22d3ee", "rgba(34, 211, 238, 0.16)");
    drawSeries(1, "#60a5fa", "rgba(96, 165, 250, 0.10)");
  }

  function setSubPane(navId, tabId, pane) {
    const nav = $(navId);
    const tab = $(tabId);
    if (!nav || !tab) return;
    nav.querySelectorAll("[data-subnav]").forEach((b) => {
      const on = b.dataset.subnav === pane;
      b.classList.toggle("active", on);
      if (b.getAttribute("role") === "tab") b.setAttribute("aria-selected", on ? "true" : "false");
    });
    tab.querySelectorAll("[data-subpane]").forEach((el) => {
      el.classList.toggle("sub-hidden", el.dataset.subpane !== pane);
    });
    requestAnimationFrame(() => updatePillGlide(nav));
  }

  function initSubNav(navId, tabId, defaultPane) {
    const nav = $(navId);
    const tab = $(tabId);
    if (!nav || !tab) return;
    nav.querySelectorAll("[data-subnav]").forEach((b) => {
      b.addEventListener("click", () => setSubPane(navId, tabId, b.dataset.subnav));
    });
    setSubPane(navId, tabId, defaultPane);
  }

  function updateChainVisual() {
    const vis = $("vpnChainVisual");
    if (!vis) return;
    const f = $("vpnChainFront")?.value || "Hop 1";
    const m = $("vpnChainMid")?.value || "Relay";
    const e = $("vpnChainExit")?.value || "Exit";
    if ($("vpnChainExitLbl")) {
      const dict = I18N[state.lang] || I18N.fa;
      $("vpnChainExitLbl").textContent = vpnState.chainPreset === "custom_3hop"
        ? (state.lang === "en" ? "Hop 3 (Exit)" : "Hop 3 (خروج / Exit)")
        : dict.vpnHop2Lbl;
    }
    if (vpnState.chainPreset === "custom_3hop") {
      vis.textContent = `💻 Device ━━▶ ${f} ━━▶ ${m} ━━▶ ${e} ━━▶ 🌐 Web`;
    } else if (vpnState.chainPreset === "pre_chain") {
      vis.textContent = `💻 Device ━━▶ 🛡️ ${f} (Pre-Chain) ━━▶ ${e} ━━▶ 🌐 Web`;
    } else if (vpnState.chainPreset === "post_chain") {
      vis.textContent = `💻 Device ━━▶ ${f} ━━▶ 🔒 ${e} (Post-Chain) ━━▶ 🌐 Web`;
    } else {
      vis.textContent = `💻 Device ━━▶ ${f} ━━▶ ${e} ━━▶ 🌐 Web`;
    }
  }

  function renderVpnConnections() {
    const box = $("vpnConnectionsList");
    if (!box) return;
    const conns = vpnState.connections || [];
    const q = ($("vpnConnSearch")?.value || "").trim().toLowerCase();
    const filtered = conns.filter((c) => {
      if (!q) return true;
      const meta = c.metadata || {};
      const host = `${meta.host || meta.destinationIP || ""}:${meta.destinationPort || ""}`.toLowerCase();
      const chains = (c.chains || []).join(" ").toLowerCase();
      const rule = String(c.rule || "").toLowerCase();
      return host.includes(q) || chains.includes(q) || rule.includes(q);
    });
    if ($("vpnConnCountBadge")) $("vpnConnCountBadge").textContent = String(conns.length);
    if (vpnState.status?.state !== "connected") {
      box.innerHTML = `<p class="muted small">${esc(t("vpnConnsIdle"))}</p>`;
      return;
    }
    if (!filtered.length) {
      box.innerHTML = `<p class="muted small">No active connections matching filter.</p>`;
      return;
    }
    box.innerHTML = filtered.slice(0, 80).map((c) => {
      const m = c.metadata || {};
      const host = (m.host || m.destinationIP || "—") + (m.destinationPort ? `:${m.destinationPort}` : "");
      const net = `${m.network || "tcp"}`;
      const rule = c.rule || "MATCH";
      const chain = (c.chains || []).slice().reverse().join(" → ") || "DIRECT";
      const stats = `↓${fmtBytes(c.download)} ↑${fmtBytes(c.upload)}`;
      return `<div class="vpn-conn-row">
        <div class="mono ltr" title="${esc(host)}"><strong>${esc(host)}</strong></div>
        <div><span class="badge mono">${esc(net)}</span></div>
        <div class="muted small mono">${esc(rule)}</div>
        <div class="small mono ltr" title="${esc(chain)}">${esc(chain)}</div>
        <div class="muted small mono ltr">${esc(stats)}</div>
        <button class="btn sm" data-close-conn="${esc(c.id)}" type="button" title="Close">✕</button>
      </div>`;
    }).join("");
    box.querySelectorAll("[data-close-conn]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api(`/api/vpn/connections/${encodeURIComponent(b.dataset.closeConn)}`, { method: "DELETE" });
          await refreshVpnConnections();
        } catch (e) { toast(e.message, true); }
      });
    });
  }

  async function refreshVpnConnections() {
    if (vpnState.status?.state !== "connected") {
      vpnState.connections = [];
      renderVpnConnections();
      return;
    }
    try {
      const res = await api("/api/vpn/connections");
      vpnState.connections = (res.data && Array.isArray(res.data.connections)) ? res.data.connections : [];
      renderVpnConnections();
    } catch (_) {}
  }

  async function recheckVpnNow() {
    if (vpnState.status?.state !== "connected") {
      toast("Connect VPN first to run live recheck", true);
      return;
    }
    setStatus("busy", "Re-probing VPN ping & exit IP…");
    try {
      const res = await api("/api/vpn/recheck", { method: "POST", body: "{}" });
      if (res.status) applyVpnStatus(res.status);
      toast(`Live Check: ${res.status?.ping_ms || "—"}ms · Exit ${res.status?.exit_ip || "—"}`);
      setStatus("ok", t("ready"));
    } catch (e) {
      toast(e.message, true);
      setStatus("err", "Recheck failed");
    }
  }

  function renderVpnServers(servers, activeName) {
    const sel = $("vpnServerSelect");
    const fSel = $("vpnChainFront");
    const mSel = $("vpnChainMid");
    const eSel = $("vpnChainExit");
    const grid = $("vpnServerGrid");
    const q = ($("vpnServerSearch")?.value || "").trim().toLowerCase();
    const list = Array.isArray(servers) ? servers : [];

    // Update source filter chip counts
    if ($("vpnSrvFilterBar")) {
      const favsNow = loadFavServers();
      const counts = { all: list.length, MASQUE: 0, Lantern: 0, Regional: 0, Custom: 0, SubChain: 0, Psiphon: 0, Favorites: 0 };
      list.forEach((s) => {
        if (counts[s.group] !== undefined) counts[s.group]++;
        if (favsNow.has(s.name)) counts.Favorites++;
      });
      $("vpnSrvFilterBar").querySelectorAll("button").forEach((b) => {
        const grp = b.dataset.vsfilter || "all";
        const lbl = grp === "all" ? "All" : grp === "Favorites" ? "♥ Favorites" : grp;
        b.textContent = `${lbl} (${counts[grp] ?? 0})`;
      });
    }

    // Build stable signature so 2s telemetry polling does NOT wipe open dropdowns
    const sig = list.map((s) => {
      const p = vpnState.pings[s.name];
      return `${s.name}:${p?.ping_ms || ""}`;
    }).join("|") + "::" + (activeName || "");
    const activeEl = document.activeElement;
    const userInteracting = activeEl === sel || activeEl === fSel || activeEl === mSel || activeEl === eSel;

    if (!userInteracting && sig !== vpnState.lastServerSig) {
      vpnState.lastServerSig = sig;
      [sel, fSel, mSel, eSel].forEach((s, idx) => {
        if (!s) return;
        const prev = s.value;
        s.innerHTML = "";
        if (idx === 0) {
          const autoOpt = document.createElement("option");
          autoOpt.value = "⚡ Auto-Best";
          autoOpt.textContent = state.lang === "fa" ? "انتخاب خودکار (کمترین پینگ)" : "Auto-Select (Lowest Ping)";
          s.appendChild(autoOpt);
          const fbOpt = document.createElement("option");
          fbOpt.value = "🛡️ Auto-Fallback";
          fbOpt.textContent = state.lang === "fa" ? "جایگزینی خودکار در خطا" : "Auto-Failover";
          s.appendChild(fbOpt);
        }
        list.forEach((srv, i) => {
          const opt = document.createElement("option");
          opt.value = srv.name;
          const pInfo = vpnState.pings[srv.name];
          const pTxt = pInfo && pInfo.ok && pInfo.ping_ms ? ` · ${pInfo.ping_ms}ms` : "";
          const flg = srv.flag ? `${srv.flag} ` : "";
          const ccTxt = srv.country_code ? ` [${srv.country_code}]` : "";
          opt.textContent = `${flg}[${srv.group}] ${srv.name} (${srv.protocol})${ccTxt}${pTxt}`;
          s.appendChild(opt);
          if (idx === 0 && activeName && srv.name === activeName) opt.selected = true;
          else if (prev && srv.name === prev) opt.selected = true;
          else if (!prev && idx === 2 && i === 1) opt.selected = true;
          else if (!prev && idx === 3 && i === Math.min(2, list.length - 1)) opt.selected = true;
        });
        if (idx === 0 && (activeName === "⚡ Auto-Best" || activeName === "🛡️ Auto-Fallback")) {
          s.value = activeName;
        }
      });
      updateChainVisual();
    }

    const subEpSel = $("subEntryProxySel");
    if (subEpSel && document.activeElement !== subEpSel) {
      const prevEp = subEpSel.value || "AUTO:MASQUE-H2";
      subEpSel.innerHTML =
        `<option value="AUTO:MASQUE-H2">AUTO:MASQUE-H2 (Recommended)</option>` +
        `<option value="direct">Direct (No Entry Chain)</option>` +
        list
          .filter((s) => ["MASQUE", "Custom", "Lantern"].includes(s.group))
          .map((s) => `<option value="${esc(s.name)}">[${esc(s.group)}] ${esc(s.name)}</option>`)
          .join("");
      const hasPrev = Array.from(subEpSel.options).some((o) => o.value === prevEp);
      subEpSel.value = hasPrev ? prevEp : "AUTO:MASQUE-H2";
    }

    if (!grid) return;
    grid.innerHTML = "";
    const favs = loadFavServers();
    let filtered = list
      .filter((srv) => vpnState.filter === "all" || (vpnState.filter === "Favorites" ? favs.has(srv.name) : srv.group === vpnState.filter))
      .filter((srv) => vpnState.regionFilter === "all" || srv.region === vpnState.regionFilter)
      .filter((srv) => !q
        || srv.name.toLowerCase().includes(q)
        || srv.protocol.toLowerCase().includes(q)
        || srv.group.toLowerCase().includes(q)
        || (srv.country_code || "").toLowerCase().includes(q)
        || (srv.host || "").toLowerCase().includes(q));
    if (vpnState.sortByPing) {
      filtered = [...filtered].sort((a, b) => {
        const fa = favs.has(a.name) ? 0 : 1;
        const fb = favs.has(b.name) ? 0 : 1;
        if (fa !== fb) return fa - fb;
        const pa = vpnState.pings[a.name]?.ok ? (vpnState.pings[a.name]?.ping_ms || 99999) : 99999;
        const pb = vpnState.pings[b.name]?.ok ? (vpnState.pings[b.name]?.ping_ms || 99999) : 99999;
        return pa - pb;
      });
    } else {
      filtered = [...filtered].sort((a, b) => (favs.has(a.name) ? 0 : 1) - (favs.has(b.name) ? 0 : 1));
    }

    if (!filtered.length) {
      const wrap = document.createElement("div");
      wrap.className = "vpn-empty-state";
      const msg = document.createElement("div");
      msg.className = "muted small";
      msg.textContent = state.lang === "en"
        ? "No servers match the active filters."
        : "سروری با فیلترهای فعلی پیدا نشد.";
      const actions = document.createElement("div");
      actions.className = "row";
      const resetBtn = document.createElement("button");
      resetBtn.type = "button";
      resetBtn.className = "btn sm";
      resetBtn.textContent = state.lang === "en" ? "Reset Filters" : "پاک کردن فیلترها";
      resetBtn.addEventListener("click", () => {
        vpnState.filter = "all";
        vpnState.regionFilter = "all";
        if ($("vpnServerSearch")) $("vpnServerSearch").value = "";
        $("vpnSrvFilterBar")?.querySelectorAll("button").forEach((x) => x.classList.toggle("active", x.dataset.vsfilter === "all"));
        $("vpnRegionFilterBar")?.querySelectorAll("button").forEach((x) => x.classList.toggle("active", x.dataset.vrfilter === "all"));
        renderVpnServers(list, activeName);
      });
      const syncBtn = document.createElement("button");
      syncBtn.type = "button";
      syncBtn.className = "btn sm primary";
      syncBtn.textContent = state.lang === "en" ? "Sync Pool" : "همگام‌سازی";
      syncBtn.addEventListener("click", () => syncVpnPool(true));
      actions.append(resetBtn, syncBtn);
      wrap.append(msg, actions);
      grid.appendChild(wrap);
      return;
    }

    filtered.forEach((srv) => {
      const row = document.createElement("div");
      row.className = "vpn-srv-row" + (srv.name === activeName ? " active" : "");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "vpn-srv-chip" + (srv.name === activeName ? " active" : "");
      const pInfo = vpnState.pings[srv.name];
      if (pInfo) {
        const dot = document.createElement("span");
        const ms = Number(pInfo.ping_ms || 0);
        const cls = !pInfo.ok ? "bad" : ms <= 120 ? "good" : ms <= 280 ? "mid" : "bad";
        dot.className = `ping-dot ${cls}`;
        btn.appendChild(dot);
      }
      const pSuffix = pInfo ? (pInfo.ok && pInfo.ping_ms ? ` · ${pInfo.ping_ms}ms` : " · ×") : "";
      const flg = srv.flag ? `${srv.flag} ` : "";
      btn.appendChild(document.createTextNode(`${flg}${srv.name} · ${srv.protocol}${pSuffix}`));
      btn.addEventListener("click", async () => {
        if ($("vpnServerSelect")) $("vpnServerSelect").value = srv.name;
        if ($("vpnActiveServerLbl") && vpnState.status?.state !== "connected") {
          $("vpnActiveServerLbl").textContent = srv.name;
        }
        if (vpnState.status && vpnState.status.state === "connected") {
          try {
            const r = await api("/api/vpn/select", { method: "POST", body: JSON.stringify({ server_name: srv.name }) });
            if (r.status) applyVpnStatus(r.status);
          } catch (e) { toast(e.message, true); }
        } else {
          renderVpnServers(list, srv.name);
        }
      });
      const heart = createLiquidHeartBtn(srv.name, () => renderVpnServers(list, activeName));
      row.append(btn, heart);
      grid.appendChild(row);
    });
    handoffReveal(grid);
  }

  function applyVpnStatus(st) {
    if (!st) return;
    vpnState.status = st;
    const orb = $("vpnPowerOrb");
    const lbl = $("vpnOrbLabel");
    const badge = $("vpnStateBadge");
    if (orb) orb.dataset.state = st.state || "disconnected";
    if (lbl) {
      if (state.lang === "en") {
        lbl.textContent = st.state === "connected" ? "Disconnect" : st.state === "connecting" ? "Connecting…" : "Connect";
      } else {
        lbl.textContent = st.state === "connected" ? "قطع اتصال" : st.state === "connecting" ? "در حال اتصال…" : "اتصال";
      }
    }
    if (badge) {
      const map = state.lang === "en"
        ? { disconnected: "Disconnected", connecting: "Connecting…", connected: "Connected", error: `Error: ${st.error || "Error"}` }
        : { disconnected: "قطع است · Disconnected", connecting: "در حال اتصال… Connecting", connected: "متصل · Connected", error: `خطا: ${st.error || "Error"}` };
      badge.textContent = map[st.state] || st.state;
    }
    if ($("railVpnDot")) {
      $("railVpnDot").className = "dot " + (st.state === "connected" ? "ok" : st.state === "connecting" ? "busy" : st.state === "error" ? "err" : "");
    }
    if ($("railVpnText")) {
      $("railVpnText").textContent = st.state === "connected"
        ? `${st.server_name || "VPN"}${st.ping_ms != null ? " · " + st.ping_ms + "ms" : ""}`
        : t("vpnMiniIdle");
    }
    if ($("vpnHealthBadge")) {
      $("vpnHealthBadge").hidden = !st.health_grade;
      if (st.health_grade) {
        $("vpnHealthBadge").textContent = `Grade ${st.health_grade}`;
        $("vpnHealthBadge").className = "badge " + (st.health_grade === "Degraded" ? "warn" : "ok");
      }
    }
    if ($("vpnFailoverBadge")) $("vpnFailoverBadge").textContent = `Failovers: ${st.failover_count || 0}`;
    if ($("vpnActiveServerLbl")) $("vpnActiveServerLbl").textContent = st.server_name || $("vpnServerSelect")?.value || "⚡ Auto-Best";
    if ($("vpnResolvedServerLbl")) {
      $("vpnResolvedServerLbl").hidden = !st.resolved_server;
      if (st.resolved_server) $("vpnResolvedServerLbl").textContent = `→ ${st.resolved_server}`;
    }
    if ($("vpnActiveChainLbl")) {
      $("vpnActiveChainLbl").hidden = !st.chain_enabled || !st.chain_summary;
      if (st.chain_summary) $("vpnActiveChainLbl").textContent = `Chain: ${st.chain_summary}`;
    }
    if ($("vpnExitPinPill")) {
      const pinCc = st.exit_pin_country ? ` (${st.exit_pin_country})` : "";
      const pinTarget = st.exit_pin_target ? ` → ${st.exit_pin_target}` : "";
      $("vpnExitPinPill").textContent = st.exit_pin_active
        ? `📌 Exit Pin${pinCc}${pinTarget}`
        : "📌 Exit Pin: Off";
      $("vpnExitPinPill").className = "badge ltr " + (
        !st.exit_pin_active ? "" : (st.exit_pin_status === "matched_exact" || st.exit_pin_status === "matched_region" ? "ok" : "warn")
      );
    }
    if ($("vpnExitPinNotice")) {
      $("vpnExitPinNotice").hidden = !st.exit_pin_notice;
      if (st.exit_pin_notice) {
        $("vpnExitPinNotice").innerHTML = "";
        const span = document.createElement("span");
        span.textContent = `⚠️ ${st.exit_pin_notice} `;
        $("vpnExitPinNotice").appendChild(span);
        if (st.exit_pin_country) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn sm primary";
          btn.style.marginInlineStart = "8px";
          btn.textContent = `🔍 Discover ${st.exit_pin_country}`;
          btn.addEventListener("click", () => discoverRegionServers(st.exit_pin_country));
          $("vpnExitPinNotice").appendChild(btn);
        }
      }
    }
    if ($("mobileVpnDot") && $("railVpnDot")) {
      $("mobileVpnDot").className = $("railVpnDot").className;
    }
    if ($("vpnAdBlockPill")) {
      $("vpnAdBlockPill").textContent = st.adblock_active ? "🥷 AdBlock: On" : "🥷 AdBlock: Off";
      $("vpnAdBlockPill").className = "badge ltr " + (st.adblock_active ? "ok" : "");
    }
    if ($("vpnSniPill")) {
      $("vpnSniPill").textContent = st.sni_spoof_active ? "🛡️ SNI Spoof: On" : "🛡️ SNI Spoof: Off";
      $("vpnSniPill").className = "badge ltr " + (st.sni_spoof_active ? "ok" : "");
    }
    if ($("vpnChainApplyBtn")) {
      $("vpnChainApplyBtn").hidden = !(st.state === "connected" && vpnState.chainDirty);
    }
    if ($("vpnAdminBadge")) {
      $("vpnAdminBadge").textContent = st.is_admin ? "Admin Elevated" : "Standard User";
      $("vpnAdminBadge").className = "badge " + (st.is_admin ? "ok" : "");
    }
    if ($("vpnWintunBadge")) {
      $("vpnWintunBadge").textContent = st.wintun_available ? "wintun.dll: Ready" : "wintun.dll: Missing";
      $("vpnWintunBadge").className = "badge " + (st.wintun_available ? "ok" : "warn");
    }
    if ($("vpnElevateBtn")) {
      $("vpnElevateBtn").hidden = !!st.is_admin || vpnState.mode !== "tun";
    }
    if ($("vpnDownRate")) $("vpnDownRate").textContent = `↓ ${fmtBytes(st.down_bps)}/s`;
    if ($("vpnUpRate")) $("vpnUpRate").textContent = `↑ ${fmtBytes(st.up_bps)}/s`;
    if ($("vpnDownTotal")) $("vpnDownTotal").textContent = `Total: ↓${fmtBytes(st.down_total)} · ↑${fmtBytes(st.up_total)}`;
    if ($("vpnPingVal")) $("vpnPingVal").textContent = st.ping_ms != null ? `${st.ping_ms} ms` : "— ms";
    if ($("vpnProtoVal")) $("vpnProtoVal").textContent = st.server_protocol || "—";
    if ($("vpnExitIpVal")) $("vpnExitIpVal").textContent = st.exit_ip ? `${st.exit_ip}${st.exit_country ? " (" + st.exit_country + ")" : ""}` : "—";
    if ($("vpnWarpVal")) $("vpnWarpVal").textContent = `WARP: ${st.warp_status || "—"}`;
    if ($("vpnUptimeVal")) $("vpnUptimeVal").textContent = fmtUptime(st.uptime_secs);
    if ($("vpnPortBadge")) $("vpnPortBadge").textContent = `Port: ${st.mixed_port || 17890}`;
    if ($("vpnLocalProxyAddr")) $("vpnLocalProxyAddr").textContent = `127.0.0.1:${st.mixed_port || 17890}`;
    if ($("vpnLocalProxyBar")) {
      $("vpnLocalProxyBar").hidden = !(st.state === "connected" || vpnState.mode === "local_only");
    }
    if ($("vpnTunOptsBar")) {
      $("vpnTunOptsBar").hidden = vpnState.mode !== "tun";
    }
    if ($("vpnConnCountBadge") && st.active_connections_count != null) {
      $("vpnConnCountBadge").textContent = String(st.active_connections_count);
    }
    if (st.state === "connected") {
      if (st.mode) {
        vpnState.mode = st.mode;
        $("vpnModeSeg")?.querySelectorAll("button").forEach((x) => x.classList.toggle("active", x.dataset.vmode === st.mode));
      }
      if (st.routing_mode) {
        vpnState.routing_mode = st.routing_mode;
        $("vpnRouteSeg")?.querySelectorAll("button").forEach((x) => x.classList.toggle("active", x.dataset.vroute === st.routing_mode));
      }
      if (st.core_engine && $("vpnEngineSeg")) {
        vpnState.core_engine = st.core_engine;
        $("vpnEngineSeg").querySelectorAll("button").forEach((x) => x.classList.toggle("active", x.dataset.vengine === st.core_engine));
      }
      if ($("vpnMixedPort") && st.mixed_port && document.activeElement !== $("vpnMixedPort")) {
        $("vpnMixedPort").value = st.mixed_port;
      }
      if ($("vpnChainEnabled") && typeof st.chain_enabled === "boolean") {
        $("vpnChainEnabled").checked = st.chain_enabled;
      }
    }
    drawTrafficSparkline(st.traffic_history);
    if (Array.isArray(st.available_servers)) {
      renderVpnServers(st.available_servers, st.server_name || $("vpnServerSelect")?.value);
    }
    updateChainVisual();
  }

  async function refreshVpnStatus() {
    try {
      const res = await api("/api/vpn/status");
      if (res.status) applyVpnStatus(res.status);
    } catch (_) {}
  }

  async function refreshVpnLogs() {
    try {
      const res = await api("/api/vpn/logs");
      if ($("vpnLogsBox") && Array.isArray(res.logs)) {
        $("vpnLogsBox").textContent = res.logs.length ? res.logs.join("\n") : "VPN engine idle.";
        $("vpnLogsBox").scrollTop = $("vpnLogsBox").scrollHeight;
      }
    } catch (_) {}
  }

  async function syncVpnPool(refreshLantern = true) {
    const syncBtn = $("vpnSyncBtn");
    btnProgress.start(syncBtn);
    setBtnLoading($("vpnPoolReloadBtn"), true);
    renderSkeleton($("vpnServerGrid"), "chip", 6);
    let ok = false;
    try {
      btnProgress.update(syncBtn, 45);
      const res = await api("/api/vpn/sync", {
        method: "POST",
        body: JSON.stringify({ refresh_lantern: refreshLantern }),
      });
      btnProgress.update(syncBtn, 90);
      if (res.status) applyVpnStatus(res.status);
      if (res.counts) {
        toast(`Pool synced: ${res.counts.total} servers (MASQUE ${res.counts.masque} · Lantern ${res.counts.lantern} · Custom ${res.counts.custom})`);
      }
      ok = true;
    } catch (e) {
      toast(e.message, true);
    } finally {
      btnProgress.finish(syncBtn, ok);
      setBtnLoading($("vpnPoolReloadBtn"), false);
    }
  }

  async function connectServerInVpn(hintName) {
    switchTab("vpn");
    await refreshVpnStatus();
    const list = vpnState.status?.available_servers || [];
    const needle = String(hintName || "").trim().toLowerCase();
    const match = list.find((s) => s.name.toLowerCase() === needle)
      || list.find((s) => s.name.toLowerCase().includes(needle))
      || list.find((s) => (s.host || "").toLowerCase() === needle);
    const chosen = match ? match.name : "⚡ Auto-Best";
    if ($("vpnServerSelect")) $("vpnServerSelect").value = chosen;
    if ($("vpnActiveServerLbl")) $("vpnActiveServerLbl").textContent = chosen;
    renderVpnServers(list, chosen);

    const curState = vpnState.status?.state || "disconnected";
    if (curState === "connected" && chosen) {
      try {
        const res = await api("/api/vpn/select", { method: "POST", body: JSON.stringify({ server_name: chosen }) });
        if (res.status) applyVpnStatus(res.status);
        refreshVpnLogs();
        toast(`Switched VPN to ${chosen}`);
      } catch (e) { toast(e.message, true); }
    } else {
      await toggleVpnConnection();
    }
  }

  async function toggleVpnConnection() {
    const curState = vpnState.status ? vpnState.status.state : "disconnected";
    if (curState === "connected" || curState === "connecting") {
      try {
        const res = await api("/api/vpn/disconnect", { method: "POST" });
        vpnState.chainDirty = false;
        if (res.status) applyVpnStatus(res.status);
        refreshVpnLogs();
        toast("VPN disconnected");
      } catch (e) { toast(e.message, true); }
      return;
    }

    if ($("vpnPowerOrb")) $("vpnPowerOrb").dataset.state = "connecting";
    if ($("vpnOrbLabel")) $("vpnOrbLabel").textContent = state.lang === "en" ? "Connecting…" : "در حال اتصال…";
    try {
      const payload = {
        server_name: $("vpnServerSelect")?.value || null,
        mode: vpnState.mode,
        routing_mode: vpnState.routing_mode,
        core_engine: vpnState.core_engine || "mihomo",
        chain_enabled: !!$("vpnChainEnabled")?.checked,
        chain_preset: vpnState.chainPreset || "custom_2hop",
        chain_front_name: $("vpnChainFront")?.value || null,
        chain_mid_name: vpnState.chainPreset === "custom_3hop" ? ($("vpnChainMid")?.value || null) : null,
        chain_exit_name: $("vpnChainExit")?.value || null,
        mixed_port: parseInt($("vpnMixedPort")?.value || "17890", 10) || 17890,
        allow_lan: !!$("vpnAllowLan")?.checked,
        auto_failover: $("vpnAutoFailover") ? $("vpnAutoFailover").checked : true,
        exit_pin_country: $("vpnExitPinCountry")?.value || null,
        tun_stack: $("vpnTunStack")?.value || "mixed",
        tun_mtu: parseInt($("vpnTunMtu")?.value || "1500", 10) || 1500,
        strict_route: $("vpnStrictRoute") ? $("vpnStrictRoute").checked : true,
      };
      const res = await api("/api/vpn/connect", { method: "POST", body: JSON.stringify(payload) });
      vpnState.chainDirty = false;
      if (res.status) applyVpnStatus(res.status);
      refreshVpnLogs();
      refreshVpnConnections();
      toast("VPN Connected");
    } catch (e) {
      refreshVpnStatus();
      refreshVpnLogs();
      toast(e.message, true);
    }
  }

  function initVpnPanel() {
    initSubNav("vpnSubNav", "tab-vpn", "overview");
    initSubNav("mixedSubNav", "tab-mixed", "overview");
    initSubNav("latencySubNav", "tab-latency", "scanner");
    if ($("vpnPowerOrb")) $("vpnPowerOrb").addEventListener("click", toggleVpnConnection);
    if ($("vpnRefreshLogsBtn")) $("vpnRefreshLogsBtn").addEventListener("click", refreshVpnLogs);
    if ($("vpnCopyLogsBtn")) $("vpnCopyLogsBtn").addEventListener("click", () => copyText($("vpnLogsBox")?.textContent || ""));
    if ($("vpnSyncBtn")) $("vpnSyncBtn").addEventListener("click", () => syncVpnPool(true));
    if ($("vpnPoolReloadBtn")) $("vpnPoolReloadBtn").addEventListener("click", () => syncVpnPool(true));
    if ($("vpnRecheckPingBtn")) $("vpnRecheckPingBtn").addEventListener("click", recheckVpnNow);
    if ($("vpnRecheckIpBtn")) $("vpnRecheckIpBtn").addEventListener("click", recheckVpnNow);
    if ($("vpnSortPingBtn")) {
      $("vpnSortPingBtn").addEventListener("click", () => {
        vpnState.sortByPing = !vpnState.sortByPing;
        $("vpnSortPingBtn").classList.toggle("primary", vpnState.sortByPing);
        if (vpnState.status?.available_servers) {
          renderVpnServers(vpnState.status.available_servers, $("vpnServerSelect")?.value);
        }
      });
    }
    if ($("vpnCopyHttpBtn")) $("vpnCopyHttpBtn").addEventListener("click", () => copyText(`http://127.0.0.1:${$("vpnMixedPort")?.value || 17890}`));
    if ($("vpnCopySocksBtn")) $("vpnCopySocksBtn").addEventListener("click", () => copyText(`socks5://127.0.0.1:${$("vpnMixedPort")?.value || 17890}`));
    if ($("vpnCopyPsEnvBtn")) {
      $("vpnCopyPsEnvBtn").addEventListener("click", () => {
        const p = $("vpnMixedPort")?.value || 17890;
        copyText(`$env:HTTP_PROXY="http://127.0.0.1:${p}"; $env:HTTPS_PROXY="http://127.0.0.1:${p}"`);
      });
    }
    if ($("vpnConnRefreshBtn")) $("vpnConnRefreshBtn").addEventListener("click", refreshVpnConnections);
    if ($("vpnConnSearch")) $("vpnConnSearch").addEventListener("input", renderVpnConnections);
    if ($("vpnFlushDnsBtn")) {
      $("vpnFlushDnsBtn").addEventListener("click", async () => {
        try {
          await api("/api/vpn/flush-dns", { method: "POST", body: "{}" });
          toast("Fake-IP DNS cache flushed ✓");
        } catch (e) { toast(e.message, true); }
      });
    }
    if ($("vpnConnCloseAllBtn")) {
      attachHoldToConfirm($("vpnConnCloseAllBtn"), async () => {
        try {
          await api("/api/vpn/connections", { method: "DELETE" });
          await refreshVpnConnections();
          toast("Closed all active connections ✓");
        } catch (e) { toast(e.message, true); }
      }, 850);
    }
    if ($("vpnChainPresetBar")) {
      $("vpnChainPresetBar").querySelectorAll("[data-cpreset]").forEach((b) => {
        b.addEventListener("click", () => {
          vpnState.chainPreset = b.dataset.cpreset || "custom_2hop";
          $("vpnChainPresetBar").querySelectorAll("[data-cpreset]").forEach((x) => x.classList.toggle("active", x === b));
          if ($("vpnChainMidWrap")) $("vpnChainMidWrap").hidden = vpnState.chainPreset !== "custom_3hop";
          if ($("vpnChainEnabled") && !$("vpnChainEnabled").checked) $("vpnChainEnabled").checked = true;
          vpnState.chainDirty = true;
          if ($("vpnChainApplyBtn")) $("vpnChainApplyBtn").hidden = !(vpnState.status?.state === "connected");
          updateChainVisual();
        });
      });
    }
    if ($("vpnChainSwapBtn")) {
      $("vpnChainSwapBtn").addEventListener("click", () => {
        const f = $("vpnChainFront");
        const e = $("vpnChainExit");
        if (f && e && f.value && e.value) {
          const tmp = f.value;
          f.value = e.value;
          e.value = tmp;
          vpnState.chainDirty = true;
          if ($("vpnChainApplyBtn")) $("vpnChainApplyBtn").hidden = !(vpnState.status?.state === "connected");
          updateChainVisual();
        }
      });
    }
    if ($("vpnChainTestBtn")) {
      $("vpnChainTestBtn").addEventListener("click", async () => {
        if ($("vpnPingAllBtn")) $("vpnPingAllBtn").click();
      });
    }
    if ($("vpnPsiphonDetectBtn")) $("vpnPsiphonDetectBtn").addEventListener("click", detectPsiphon);
    if ($("vpnPsiphonProbeBtn")) $("vpnPsiphonProbeBtn").addEventListener("click", probePsiphon);
    if ($("vpnPsiphonStartBtn")) $("vpnPsiphonStartBtn").addEventListener("click", startPsiphonBridge);
    if ($("vpnPsiphonStopBtn")) $("vpnPsiphonStopBtn").addEventListener("click", stopPsiphonBridge);
    if ($("vpnQuickAddToggleBtn") && $("vpnQuickAddBox")) {
      $("vpnQuickAddToggleBtn").addEventListener("click", () => {
        setSubPane("vpnSubNav", "tab-vpn", "overview");
        const nextHidden = !$("vpnQuickAddBox").hidden;
        $("vpnQuickAddBox").hidden = nextHidden;
        if (!nextHidden) {
          openOriginAware($("vpnQuickAddBox"), $("vpnQuickAddToggleBtn"));
          $("vpnQuickAddInput")?.focus();
        }
      });
    }
    if ($("vpnQuickAddCancelBtn") && $("vpnQuickAddBox")) {
      $("vpnQuickAddCancelBtn").addEventListener("click", () => {
        $("vpnQuickAddBox").hidden = true;
      });
    }
    if ($("vpnQuickAddSubmitBtn")) {
      $("vpnQuickAddSubmitBtn").addEventListener("click", async () => {
        const raw = ($("vpnQuickAddInput")?.value || "").trim();
        if (!raw) return;
        $("vpnQuickAddSubmitBtn").disabled = true;
        try {
          let added = 0;
          if (/^https?:\/\//i.test(raw) && !raw.includes("\n")) {
            const r = await api("/api/custom/import-sub", { method: "POST", body: JSON.stringify({ url: raw }) });
            added = r.added || 0;
          } else {
            const r = await api("/api/custom", { method: "POST", body: JSON.stringify({ links: raw }) });
            added = r.added || 0;
          }
          if ($("vpnQuickAddInput")) $("vpnQuickAddInput").value = "";
          if ($("vpnQuickAddBox")) $("vpnQuickAddBox").hidden = true;
          await loadCustomNodes();
          await refreshVpnStatus();
          toast(`Added ${added} server(s) to VPN Pool ✓`);
        } catch (e) {
          toast(e.message, true);
        } finally {
          $("vpnQuickAddSubmitBtn").disabled = false;
        }
      });
    }
    if ($("vpnGoScanBtn")) {
      $("vpnGoScanBtn").addEventListener("click", () => { switchTab("latency"); });
    }
    if ($("vpnServerSelect")) {
      $("vpnServerSelect").addEventListener("change", async () => {
        const name = $("vpnServerSelect").value;
        if ($("vpnActiveServerLbl")) $("vpnActiveServerLbl").textContent = name;
        if (vpnState.status?.state === "connected") {
          try {
            const r = await api("/api/vpn/select", { method: "POST", body: JSON.stringify({ server_name: name }) });
            if (r.status) applyVpnStatus(r.status);
          } catch (e) { toast(e.message, true); }
        } else if (vpnState.status?.available_servers) {
          renderVpnServers(vpnState.status.available_servers, name);
        }
      });
    }
    ["vpnChainEnabled", "vpnChainFront", "vpnChainMid", "vpnChainExit"].forEach((id) => {
      if ($(id)) {
        $(id).addEventListener("change", () => {
          const same = $("vpnChainEnabled")?.checked
            && $("vpnChainFront")?.value
            && $("vpnChainFront").value === $("vpnChainExit")?.value;
          if (same) {
            toast("Hop 1 (Entry) and Exit Hop must be different servers", true);
          }
          vpnState.chainDirty = true;
          if ($("vpnChainApplyBtn")) {
            $("vpnChainApplyBtn").hidden = !(vpnState.status?.state === "connected" && vpnState.chainDirty);
          }
          updateChainVisual();
        });
      }
    });
    if ($("vpnChainApplyBtn")) {
      $("vpnChainApplyBtn").addEventListener("click", safeAsync(async () => {
        await api("/api/vpn/disconnect", { method: "POST" }).catch(() => {});
        vpnState.status = { ...(vpnState.status || {}), state: "disconnected" };
        await toggleVpnConnection();
      }));
    }
    if ($("vpnPingAllBtn")) {
      $("vpnPingAllBtn").addEventListener("click", async () => {
        const pBtn = $("vpnPingAllBtn");
        btnProgress.start(pBtn);
        let ok = false;
        try {
          btnProgress.update(pBtn, 45);
          const res = await api("/api/vpn/ping-all", {
            method: "POST",
            body: JSON.stringify(getProbeModeFlags()),
          });
          btnProgress.update(pBtn, 90);
          (res.results || []).forEach((r) => { vpnState.pings[r.name] = r; });
          if (vpnState.status?.available_servers) {
            renderVpnServers(vpnState.status.available_servers, $("vpnServerSelect")?.value);
          }
          const okCnt = (res.results || []).filter((r) => r.ok).length;
          toast(`Benchmark complete: ${okCnt}/${(res.results || []).length} reachable`);
          ok = true;
        } catch (e) { toast(e.message, true); }
        finally { btnProgress.finish(pBtn, ok); }
      });
    }
    if ($("vpnSrvFilterBar")) {
      $("vpnSrvFilterBar").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
        $("vpnSrvFilterBar").querySelectorAll("button").forEach((x) => x.classList.remove("active"));
        b.classList.add("active");
        vpnState.filter = b.dataset.vsfilter || "all";
        if (vpnState.status?.available_servers) {
          renderVpnServers(vpnState.status.available_servers, $("vpnServerSelect")?.value);
        }
      }));
    }
    if ($("vpnRegionFilterBar")) {
      $("vpnRegionFilterBar").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
        $("vpnRegionFilterBar").querySelectorAll("button").forEach((x) => x.classList.remove("active"));
        b.classList.add("active");
        vpnState.regionFilter = b.dataset.vrfilter || "all";
        if (vpnState.status?.available_servers) {
          renderVpnServers(vpnState.status.available_servers, $("vpnServerSelect")?.value);
        }
      }));
    }
    if ($("vpnServerSearch")) {
      $("vpnServerSearch").addEventListener("input", () => {
        if (vpnState.status?.available_servers) {
          renderVpnServers(vpnState.status.available_servers, $("vpnServerSelect")?.value);
        }
      });
    }
    if ($("vpnModeSeg")) {
      $("vpnModeSeg").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
        $("vpnModeSeg").querySelectorAll("button").forEach((x) => x.classList.remove("active"));
        b.classList.add("active");
        vpnState.mode = b.dataset.vmode || "system_proxy";
        if ($("vpnElevateBtn")) {
          $("vpnElevateBtn").hidden = !!(vpnState.status?.is_admin) || vpnState.mode !== "tun";
        }
        if ($("vpnTunOptsBar")) {
          $("vpnTunOptsBar").hidden = vpnState.mode !== "tun";
        }
        if ($("vpnLocalProxyBar")) {
          $("vpnLocalProxyBar").hidden = !(vpnState.mode === "local_only" || vpnState.status?.state === "connected");
        }
      }));
    }
    if ($("vpnRouteSeg")) {
      $("vpnRouteSeg").querySelectorAll("button").forEach((b) => b.addEventListener("click", async () => {
        $("vpnRouteSeg").querySelectorAll("button").forEach((x) => x.classList.remove("active"));
        b.classList.add("active");
        vpnState.routing_mode = b.dataset.vroute || "rule";
        if (vpnState.status?.state === "connected") {
          try {
            const res = await api("/api/vpn/mode", { method: "POST", body: JSON.stringify({ mode: vpnState.routing_mode }) });
            if (res.status) applyVpnStatus(res.status);
          } catch (e) { toast(e.message, true); }
        }
      }));
    }
    if ($("vpnEngineSeg")) {
      $("vpnEngineSeg").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
        $("vpnEngineSeg").querySelectorAll("button").forEach((x) => x.classList.remove("active"));
        b.classList.add("active");
        vpnState.core_engine = b.dataset.vengine || "mihomo";
        requestAnimationFrame(() => updatePillGlide($("vpnEngineSeg")));
        toast(`VPN Engine: ${vpnState.core_engine === "xray" ? "Xray-core v26" : "Mihomo"}`);
      }));
    }
    if ($("vpnElevateBtn")) {
      $("vpnElevateBtn").addEventListener("click", async () => {
        try {
          await api("/api/vpn/elevate", { method: "POST" });
          toast("Relaunching as Administrator...");
        } catch (e) { toast(e.message, true); }
      });
    }
    if ($("vpnIpv6CheckBtn")) $("vpnIpv6CheckBtn").addEventListener("click", refreshIpv6Status);
    if ($("vpnApplyBypassBtn")) $("vpnApplyBypassBtn").addEventListener("click", () => applyPattngPreset("chatgpt.com", "firefox"));
    if ($("subPresetFreesocksBtn")) {
      $("subPresetFreesocksBtn").addEventListener("click", () => {
        if ($("subNameInput")) $("subNameInput").value = "Upstream Chained Sub";
        if ($("subUrlInput")) {
          $("subUrlInput").value = "";
          $("subUrlInput").placeholder = "https://example.com/sub/... (paste your upstream sub URL)";
          $("subUrlInput").focus();
        }
        if ($("subEntryProxySel")) $("subEntryProxySel").value = "AUTO:MASQUE-H2";
        if ($("subPrefSniSel")) $("subPrefSniSel").value = "chatgpt.com";
        toast("Upstream chain template filled — paste your sub URL & save ✓");
      });
    }
    if ($("subSaveBtn")) $("subSaveBtn").addEventListener("click", saveAndUpdateChainedSub);
    refreshIpv6Status();
    loadChainedSubs();
    refreshVpnStatus();
    if (!vpnState.pollTimer) {
      vpnState.pollTimer = setInterval(() => {
        if (vpnState.status?.state === "connected" || vpnState.status?.state === "connecting") {
          refreshVpnStatus();
          refreshVpnLogs();
          if (vpnState.status?.state === "connected" && $("tab-vpn")?.classList.contains("active")) {
            refreshVpnConnections();
          }
        }
      }, 2000);
    }
  }

  async function refreshIpv6Status() {
    const b = $("vpnIpv6Badge");
    if (!b) return;
    b.textContent = "IPv6: Checking…";
    b.className = "badge mono";
    try {
      const res = await api("/api/network/ipv6-check");
      if (res.ipv6_available) {
        b.textContent = `IPv6: Active (${res.rtt_ms ?? 0}ms)`;
        b.className = "badge mono ok";
      } else {
        b.textContent = "IPv6: Unavailable (MASQUE H2 + Bypass SNI Needed)";
        b.className = "badge mono warn";
      }
      b.title = state.lang === "fa" ? (res.recommendation_fa || "") : (res.recommendation_en || "");
    } catch {
      b.textContent = "IPv6: Unknown";
      b.className = "badge mono warn";
    }
  }

  async function applyPattngPreset(sni, fingerprint = "firefox") {
    try { navigator.clipboard?.writeText(sni).catch(() => {}); } catch {}
    try {
      const res = await api("/api/masque/apply-bypass-preset", {
        method: "POST",
        body: JSON.stringify({ sni, fingerprint, mode: "h2" }),
      });
      if ($("mCustomSni")) $("mCustomSni").value = "";
      if ($("mSni")) {
        const hasOpt = Array.from($("mSni").options).some((o) => o.value === sni);
        if (hasOpt) $("mSni").value = sni;
        else if ($("mCustomSni")) $("mCustomSni").value = sni;
      }
      if ($("mMode")) $("mMode").value = "h2";
      if ($("mFingerprint")) $("mFingerprint").value = fingerprint;
      if (Array.isArray(res.aether_links)) state.aetherLinks = res.aether_links;
      if (res.vpn_status) applyVpnStatus(res.vpn_status);
      document.querySelectorAll("[data-psni]").forEach((el) => {
        el.classList.toggle("active", el.dataset.psni === sni);
      });
      await generateMasque().catch(() => {});
      toast(`Applied H2-Stealth bypass: ${sni} (H2 + ${fingerprint}) ✓`);
    } catch (e) { toast(e.message, true); }
  }

  function renderChainedSubs(subs) {
    const box = $("vpnChainedSubList");
    if (!box) return;
    const list = Array.isArray(subs) ? subs : [];
    if (!list.length) {
      box.innerHTML = `<p class="muted small">No chained subscriptions saved yet. Use the preset above to add one.</p>`;
      return;
    }
    box.innerHTML = list.map((s) => `<div class="sub-chain-row" data-subid="${esc(s.id)}">
      <div class="sub-chain-meta">
        <div class="row" style="gap:6px;flex-wrap:wrap">
          <strong>${esc(s.name)}</strong>
          <span class="badge mono">${esc(s.entry_proxy || "Direct")}</span>
          <span class="badge mono">SNI: ${esc(s.preferred_sni || "chatgpt.com")}</span>
          <span class="badge mono">${s.node_count || 0} nodes</span>
        </div>
        <span class="muted small mono ltr" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:480px">${esc(s.url)}</span>
        ${s.last_error ? `<span class="small" style="color:#f87171">${esc(s.last_error)}</span>` : ""}
      </div>
      <div class="row" style="gap:6px">
        <button class="btn sm" data-subupd="${esc(s.id)}" type="button">↻ Update</button>
        <button class="btn sm" data-subdel="${esc(s.id)}" type="button">🗑️</button>
      </div>
    </div>`).join("");
    box.querySelectorAll("[data-subupd]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          const res = await api(`/api/subscriptions/${encodeURIComponent(btn.dataset.subupd)}/update`, { method: "POST" });
          renderChainedSubs(res.subscriptions);
          if (res.vpn_status) applyVpnStatus(res.vpn_status);
          await loadCustomNodes().catch(() => {});
          toast(`Updated sub: ${res.added || 0} node(s) ✓`);
        } catch (e) { toast(e.message, true); }
        finally { btn.disabled = false; }
      });
    });
    box.querySelectorAll("[data-subdel]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const res = await api(`/api/subscriptions/${encodeURIComponent(btn.dataset.subdel)}`, { method: "DELETE" });
          renderChainedSubs(res.subscriptions);
          if (res.vpn_status) applyVpnStatus(res.vpn_status);
          await loadCustomNodes().catch(() => {});
          toast("Subscription removed ✓");
        } catch (e) { toast(e.message, true); }
      });
    });
  }

  async function loadChainedSubs() {
    try {
      const res = await api("/api/subscriptions");
      renderChainedSubs(res.subscriptions || []);
    } catch {}
  }

  async function saveAndUpdateChainedSub() {
    const name = ($("subNameInput")?.value || "").trim() || "Upstream Chained Sub";
    const url = ($("subUrlInput")?.value || "").trim();
    if (!url) { toast("Enter a subscription URL first", true); return; }
    const mirror_urls = ($("subMirrorsInput")?.value || "").split(",").map((x) => x.trim()).filter(Boolean);
    const entry_proxy = $("subEntryProxySel") ? $("subEntryProxySel").value : "AUTO:MASQUE-H2";
    const preferred_sni = $("subPrefSniSel") ? $("subPrefSniSel").value : "chatgpt.com";
    const btn = $("subSaveBtn");
    if (btn) btn.disabled = true;
    try {
      const saved = await api("/api/subscriptions", {
        method: "POST",
        body: JSON.stringify({ name, url, mirror_urls, entry_proxy, preferred_sni }),
      });
      renderChainedSubs(saved.subscriptions);
      const subId = saved.subscription?.id;
      if (subId) {
        try {
          const upd = await api(`/api/subscriptions/${encodeURIComponent(subId)}/update`, { method: "POST" });
          renderChainedSubs(upd.subscriptions);
          if (upd.vpn_status) applyVpnStatus(upd.vpn_status);
          await loadCustomNodes().catch(() => {});
          toast(`Saved & imported ${upd.added || 0} chained node(s) ✓`);
        } catch (ue) {
          toast(`Saved sub (update pending: ${ue.message})`, true);
        }
      }
    } catch (e) { toast(e.message, true); }
    finally { if (btn) btn.disabled = false; }
  }

  function getProbeModeFlags() {
    const direct_bypass = $("vpnDirectProbeChk")
      ? $("vpnDirectProbeChk").checked
      : ($("latDirectProbeChk") ? $("latDirectProbeChk").checked : true);
    const harsh_mode = $("vpnHarshModeChk")
      ? $("vpnHarshModeChk").checked
      : ($("latHarshModeChk") ? $("latHarshModeChk").checked : true);
    return { direct_bypass, harsh_mode };
  }

  function syncProbeModeUi(direct, harsh, egress) {
    ["vpnDirectProbeChk", "latDirectProbeChk", "sDirectProbe"].forEach((id) => {
      if ($(id)) $(id).checked = !!direct;
    });
    ["vpnHarshModeChk", "latHarshModeChk", "sHarshMode"].forEach((id) => {
      if ($(id)) $(id).checked = !!harsh;
    });
    const nicTxt = direct
      ? (egress && egress.ipv4
        ? `Direct NIC: ${egress.adapter_name ? egress.adapter_name + " · " : ""}${egress.ipv4}`
        : "Direct NIC: No-Proxy")
      : "System / Active Route";
    ["vpnEgressBadge", "latEgressBadge"].forEach((id) => {
      if ($(id)) {
        $(id).textContent = nicTxt;
        $(id).className = direct ? "badge mono ltr ok" : "badge mono ltr warn";
      }
    });
  }

  async function loadEgressInfo() {
    try {
      const res = await api("/api/network/egress-info");
      syncProbeModeUi(res.direct_probe_bypass !== false, res.harsh_network_mode !== false, res.egress);
    } catch {}
  }

  async function updateProbeMode(direct, harsh) {
    try {
      const res = await api("/api/network/probe-mode", {
        method: "POST",
        body: JSON.stringify({ direct_probe_bypass: !!direct, harsh_network_mode: !!harsh }),
      });
      syncProbeModeUi(res.direct_probe_bypass !== false, res.harsh_network_mode !== false, res.egress);
      if (state.settings) {
        state.settings.direct_probe_bypass = res.direct_probe_bypass !== false;
        state.settings.harsh_network_mode = res.harsh_network_mode !== false;
      }
    } catch (e) { toast(e.message, true); }
  }

  async function init() {
    document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
    $("mOsTabs").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => setOs(b.dataset.os)));

    const [health, meta, sRes, msRes] = await Promise.all([
      api("/health"),
      api("/api/meta"),
      api("/api/settings"),
      api("/api/mixed/settings"),
    ]);
    state.health = health;
    state.meta = meta;
    state.settings = sRes.settings;

    applyLang(state.settings.lang || "fa");
    applyTheme(state.settings.theme || "dark");
    applyAppearance(state.settings.appearance || "liquid_glass");
    applyUiScale(state.settings.ui_scale || "auto");
    initResponsiveLayout();
    $("sPort").value = state.settings.port || 8787;
    $("sAutoRefresh").value = state.settings.auto_refresh_mins ?? 15;
    if ($("sLanternSource")) {
      $("sLanternSource").value = state.settings.lantern_source || "all";
      state.lanternSource = state.settings.lantern_source || "all";
      if ($("lSourceBar")) {
        $("lSourceBar").querySelectorAll("[data-lsource]").forEach((x) => x.classList.toggle("active", x.dataset.lsource === state.lanternSource));
      }
    }
    if ($("sCustomLanternUrl")) $("sCustomLanternUrl").value = state.settings.custom_lantern_url || "";
    if ($("sSubToken")) $("sSubToken").value = state.settings.sub_token || "";
    if ($("sCoreBinDir")) $("sCoreBinDir").value = state.settings.core_bin_dir || "";
    $("sLanShare").checked = !!state.settings.lan_share;
    $("sCloseTray").checked = !!state.settings.close_to_tray;
    $("sAutostart").checked = !!state.settings.autostart;
    syncProbeModeUi(state.settings.direct_probe_bypass !== false, state.settings.harsh_network_mode !== false, null);
    loadEgressInfo();
    ["vpnDirectProbeChk", "latDirectProbeChk", "sDirectProbe"].forEach((id) => {
      if ($(id)) {
        $(id).addEventListener("change", () => {
          const d = $(id).checked;
          const h = $("vpnHarshModeChk") ? $("vpnHarshModeChk").checked : true;
          updateProbeMode(d, h);
        });
      }
    });
    ["vpnHarshModeChk", "latHarshModeChk", "sHarshMode"].forEach((id) => {
      if ($(id)) {
        $(id).addEventListener("change", () => {
          const h = $(id).checked;
          const d = $("vpnDirectProbeChk") ? $("vpnDirectProbeChk").checked : true;
          updateProbeMode(d, h);
        });
      }
    });
    $("sDataDir").textContent = "Data Dir: " + health.data_dir;
    if ($("dpapiBadge")) $("dpapiBadge").hidden = !health.dpapi_protected;

    populateSelects(meta);
    renderApiChips(meta.api_chips);
    await Promise.all([loadVault(), loadCustomNodes(), loadProfiles(), loadSnapshots(), loadIdentities()]);
    setOs("android");
    setBuilderProto("hysteria2");
    if (msRes && msRes.settings) {
      applyMixedSettingsToUI(msRes.settings);
    }
    renderPinnedStatus();
    updateTopology();
    updateSubUrls();
    initVpnPanel();
    initMotionPhysics();
    loadRegionsStatus();

    if ($("vpnCountryCountsBar")) {
      $("vpnCountryCountsBar").querySelectorAll("[data-reg-cc]").forEach((btn) => {
        btn.addEventListener("click", () => {
          $("vpnCountryCountsBar").querySelectorAll("[data-reg-cc]").forEach((x) => x.classList.remove("active"));
          btn.classList.add("active");
          selectedDiscoverCc = btn.dataset.regCc || "AE";
          if ($("vpnDiscoverCountryBtn")) {
            $("vpnDiscoverCountryBtn").textContent = state.lang === "en"
              ? `🔍 Discover ${selectedDiscoverCc} Servers`
              : `🔍 کشف سرورهای ${selectedDiscoverCc}`;
          }
          if ($("vpnServerSearch")) {
            $("vpnServerSearch").value = selectedDiscoverCc;
            if (vpnState.status?.available_servers) renderVpnServerList(vpnState.status.available_servers);
          }
        });
      });
    }
    if ($("vpnDiscoverCountryBtn")) {
      $("vpnDiscoverCountryBtn").addEventListener("click", () => discoverRegionServers(selectedDiscoverCc));
    }
    if ($("vpnDiscoverArabBtn")) {
      $("vpnDiscoverArabBtn").addEventListener("click", () => discoverRegionServers("REGION:ARAB"));
    }
    if ($("mDiscoverRegionBtn")) {
      $("mDiscoverRegionBtn").addEventListener("click", () => {
        const raw = ($("exitCountry")?.value || "").trim().split(/[\s,;]+/)[0] || "AE";
        discoverRegionServers(raw);
      });
    }

    fetchLantern(false).then(() => {
      if (msRes && msRes.settings && msRes.settings.exit_pin && msRes.settings.exit_pin.lantern_tag && $("exitServer") && !$("exitServer").value) {
        $("exitServer").value = msRes.settings.exit_pin.lantern_tag;
      }
      return generateMixed(false);
    }).catch(() => {});

    // Sidebar Language & Theme toggles (persisted)
    $("langToggleBtn").addEventListener("click", () => {
      const next = state.lang === "fa" ? "en" : "fa";
      applyLang(next);
      persistQuickSettings({ lang: next });
    });
    $("themeToggleBtn").addEventListener("click", () => {
      const order = ["dark", "amoled", "light"];
      const idx = order.indexOf(state.theme);
      const next = order[(idx + 1) % order.length];
      applyTheme(next);
      persistQuickSettings({ theme: next });
    });
    if ($("appearanceToggleBtn")) {
      $("appearanceToggleBtn").addEventListener("click", () => {
        const next = state.appearance === "liquid_glass" ? "static" : "liquid_glass";
        applyAppearance(next);
        persistQuickSettings({ appearance: next });
      });
    }

    // Command Palette
    $("cmdPaletteBtn").addEventListener("click", openCmdPalette);
    $("cmdModal").addEventListener("click", (e) => { if (e.target === $("cmdModal")) $("cmdModal").hidden = true; });
    $("cmdSearch").addEventListener("input", (e) => { state.cmdIdx = 0; renderCmdList(e.target.value); });
    $("cmdSearch").addEventListener("keydown", (e) => {
      const filtered = $("cmdList")._filtered || [];
      if (e.key === "ArrowDown") { e.preventDefault(); state.cmdIdx = (state.cmdIdx + 1) % Math.max(1, filtered.length); renderCmdList($("cmdSearch").value); }
      else if (e.key === "ArrowUp") { e.preventDefault(); state.cmdIdx = (state.cmdIdx - 1 + filtered.length) % Math.max(1, filtered.length); renderCmdList($("cmdSearch").value); }
      else if (e.key === "Enter" && filtered[state.cmdIdx]) { e.preventDefault(); $("cmdModal").hidden = true; filtered[state.cmdIdx][1](); }
    });

    // Node Modal
    $("nodeModalClose").addEventListener("click", () => { $("nodeModal").hidden = true; });
    $("nodeModal").addEventListener("click", (e) => { if (e.target === $("nodeModal")) $("nodeModal").hidden = true; });
    $("nodeModalCopy").addEventListener("click", () => copyText(state.nodeModalLink));
    $("nodeModalV2ray").addEventListener("click", () => { window.location.href = "v2rayng://install-config?url=" + encodeURIComponent(state.nodeModalLink); });
    $("nodeModalHiddify").addEventListener("click", () => { window.location.href = "hiddify://install-proxy?url=" + encodeURIComponent(state.nodeModalLink); });

    // Presets & Mixed controls
    document.querySelectorAll("[data-preset]").forEach((b) => b.addEventListener("click", () => applyPreset(b.dataset.preset)));
    $("mixedGenBtn").addEventListener("click", () => generateMixed(true));
    if ($("mixSubFmtBar")) {
      $("mixSubFmtBar").querySelectorAll("[data-subfmt]").forEach((b) => {
        b.addEventListener("click", () => {
          state.subFmt = b.dataset.subfmt;
          $("mixSubFmtBar").querySelectorAll("[data-subfmt]").forEach((x) => x.classList.toggle("active", x === b));
          updateSubUrls();
        });
      });
    }
    if ($("mixVerifySubBtn")) {
      $("mixVerifySubBtn").addEventListener("click", () => verifySubLive("mixed", state.subFmt || "auto", null));
    }
    if ($("mixQuickDlBtn")) {
      $("mixQuickDlBtn").addEventListener("click", () => {
        if (state.mixOut && state.mixOut.text) {
          instantDownload(`echelon-mixed.${state.mixOut.ext || "txt"}`, state.mixOut.text);
        }
      });
    }
    if ($("mixCopyAllLinksBtn")) {
      $("mixCopyAllLinksBtn").addEventListener("click", () => {
        if (state.mixLinks.length) copyText(state.mixLinks.map((x) => x.link).join("\n"));
      });
    }
    if ($("mixOpenResultModalBtn")) {
      $("mixOpenResultModalBtn").addEventListener("click", () => {
        openResultModal({
          title: state.lang === "en" ? "Combined Servers Ready" : "سرورهای ترکیبی آماده استفاده",
          summary: (state.mixOut && state.mixOut.summary) || "",
          filename: `echelon-mixed.${(state.mixOut && state.mixOut.ext) || "txt"}`,
          text: (state.mixOut && state.mixOut.text) || "",
          links: state.mixLinks,
        });
      });
    }
    if ($("mixAssignUserBtn")) {
      $("mixAssignUserBtn").addEventListener("click", safeAsync(async () => {
        if (!state.identities || !state.identities.length) {
          switchTab("identities");
          toast(state.lang === "en" ? "Create a user profile first" : "ابتدا یک هویت کاربر بسازید");
          return;
        }
        openResultModal({
          title: state.lang === "en" ? "Assign Current Mix to User" : "ارسال ترکیب فعلی به هویت کاربر",
          summary: state.lang === "en"
            ? "Select a user below and click 'Assign & Compile for User'."
            : "کاربر مورد نظر را در پایین انتخاب و روی «ارسال و کامپایل برای کاربر» کلیک کنید.",
          filename: `echelon-mixed.${(state.mixOut && state.mixOut.ext) || "txt"}`,
          text: (state.mixOut && state.mixOut.text) || "",
          links: state.mixLinks,
        });
      }));
    }
    ["mixIncMasque", "mixIncLantern", "mixIncCustom", "mixAdBlock", "mixBlockQuic", "mixChainMode", "mixRoutingMode", "mixFormat",
      "exitEnabled", "exitServer", "exitCountry", "exitViaMasque", "exitStrict", "exitSvcGoogle", "exitSvcAntigravity", "exitSvcGemini", "exitSvcYoutube", "exitCustomDomains",
      "psiphonEnabled", "psiphonUseExit", "psiphonMode", "psiphonHost", "psiphonPort", "psiphonRegion",
      "spoofEnabled", "spoofSni", "spoofReplaceSni", "spoofTlsFrag", "spoofRecFrag", "spoofPadding", "spoofUtls", "spoofFragLen", "spoofFragInt", "spoofAllowInsecure", "spoofApplyMasque", "spoofApplyProxies", "sniEchEnabled", "sniEchConfig", "sniXrayFinalmask",
      "abMode", "abSilentDrop", "abAntiBypass", "abDnsNoError", "abWhitelist", "abBlacklist", "abCustomLists",
      "tunEnabled", "tunStack", "clashPort", "singboxPort", "allowLan", "dnsStrategy", "clashDash", "urlTestInt", "strictExitDns"
    ].forEach((id) => {
      if ($(id)) $(id).addEventListener("change", () => generateMixed(false));
    });
    document.querySelectorAll(".ab-prov").forEach((cb) => {
      cb.addEventListener("change", () => generateMixed(false));
    });
    document.querySelectorAll("[data-region-pick]").forEach((b) => {
      b.addEventListener("click", () => {
        if ($("exitCountry")) $("exitCountry").value = b.dataset.regionPick;
        if ($("exitEnabled")) $("exitEnabled").checked = true;
        if ($("mixIncLantern") && !$("mixIncLantern").checked && !($("psiphonEnabled") && $("psiphonEnabled").checked)) {
          $("mixIncLantern").checked = true;
        }
        document.querySelectorAll("[data-region-pick]").forEach((x) => x.classList.toggle("active", x === b));
        generateMixed(false);
      });
    });
    document.querySelectorAll("[data-lcountry]").forEach((b) => {
      b.addEventListener("click", () => {
        if ($("lCountry")) $("lCountry").value = b.dataset.lcountry;
        document.querySelectorAll("[data-lcountry]").forEach((x) => x.classList.toggle("active", x === b));
        fetchLantern(false);
      });
    });
    if ($("abTestSimBtn")) {
      $("abTestSimBtn").addEventListener("click", safeAsync(async () => {
        const res = await api("/api/route/simulate", {
          method: "POST",
          body: JSON.stringify({
            targets: ["fundingchoicesmessages.google.com", "doubleclick.net", "yektanet.com", "antigravity.google"],
            settings: collectMixedSettings(),
          }),
        });
        const summary = (res.results || []).map((r) => `${r.target} → ${r.action} (${r.matched_rule || r.outbound_label})`).join(" | ");
        toast(summary || "Stealth AdBlock test completed ✓");
      }));
    }
    if ($("exitProbeBtn")) $("exitProbeBtn").addEventListener("click", probeExitCandidates);
    if ($("exitAutoPickBtn")) {
      $("exitAutoPickBtn").addEventListener("click", async () => {
        $("exitAutoPickBtn").disabled = true;
        try {
          const res = await api("/api/exit/candidates?probe=1");
          const okEntries = (res.entries || []).filter((e) => e.google_ok);
          okEntries.sort((a, b) => (a.latency_ms || 99999) - (b.latency_ms || 99999));
          const best = okEntries[0];
          if (!best) return toast("No Google-friendly Lantern server found", true);
          populateExitSelect();
          $("exitServer").value = best.tag;
          $("exitEnabled").checked = true;
          await generateMixed();
          toast(`⚡ Auto-picked ${best.flag || ""} ${best.name || best.tag} (${best.latency_ms || "?"} ms)`);
        } catch (e) { toast(e.message, true); }
        finally { $("exitAutoPickBtn").disabled = false; }
      });
    }

    // Profiles
    if ($("profileSelect")) {
      $("profileSelect").addEventListener("change", async () => {
        const id = $("profileSelect").value;
        if (!id) return;
        const res = await api(`/api/profiles/${encodeURIComponent(id)}/load`, { method: "POST", body: "{}" });
        applyMixedSettingsToUI(res.profile.mixed);
        await generateMixed();
        toast(`Loaded profile: ${res.profile.name}`);
      });
    }
    if ($("profileSaveBtn")) {
      $("profileSaveBtn").addEventListener("click", safeAsync(async () => {
        const name = await askInputModal("Profile name (e.g. Work-Antigravity, Gaming):", "");
        if (!name || !name.trim()) return;
        const res = await api("/api/profiles", {
          method: "POST",
          body: JSON.stringify({ name: name.trim(), mixed: collectMixedSettings() }),
        });
        await loadProfiles();
        $("profileSelect").value = res.profile.id;
        toast(`Saved profile: ${res.profile.name} ✓`);
      }));
    }
    if ($("profileDeleteBtn")) {
      attachHoldToConfirm($("profileDeleteBtn"), safeAsync(async () => {
        const id = $("profileSelect").value;
        if (!id) return;
        await api(`/api/profiles/${encodeURIComponent(id)}`, { method: "DELETE" });
        await loadProfiles();
        toast("Profile deleted");
      }), 850);
    }
    if ($("profileCopySubBtn")) {
      $("profileCopySubBtn").addEventListener("click", () => {
        const id = $("profileSelect").value;
        const origin = baseOrigin();
        const fmt = state.subFmt || ($("mixFormat") ? $("mixFormat").value : "auto") || "auto";
        const profQ = id ? `&profile=${encodeURIComponent(id)}` : "";
        copyText(`${origin}/sub?mode=mixed&format=${encodeURIComponent(fmt)}${profQ}${subTokenParam()}`);
      });
    }

    // Custom Rules & Route Simulator
    if ($("addRuleBtn")) {
      $("addRuleBtn").addEventListener("click", () => {
        const val = $("ruleValue").value.trim();
        if (!val) return;
        state.customRules.push({
          id: String(Date.now()),
          match_type: $("ruleType").value,
          value: val,
          action: $("ruleAction").value,
          enabled: true,
        });
        $("ruleValue").value = "";
        renderCustomRules();
        generateMixed();
      });
    }
    if ($("simRunBtn")) {
      $("simRunBtn").addEventListener("click", () => {
        const list = $("simDomainInput").value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
        runRouteSim(list).catch((e) => toast(e.message, true));
      });
    }
    if ($("simSuiteBtn")) {
      $("simSuiteBtn").addEventListener("click", () => {
        runRouteSim([
          "antigravity.google",
          "antigravity-pa.googleapis.com",
          "cloudcode-pa.googleapis.com",
          "gemini.google.com",
          "www.google.com",
          "doubleclick.net",
          "digikala.com",
          "github.com",
        ]).catch((e) => toast(e.message, true));
      });
    }

    if ($("mixDiffBtn")) {
      $("mixDiffBtn").addEventListener("click", () => {
        state.showDiff = !state.showDiff;
        $("mixDiffBtn").classList.toggle("active", state.showDiff);
        renderDiffView();
      });
    }
    if ($("mixBundleBtn")) {
      $("mixBundleBtn").addEventListener("click", async () => {
        try {
          const res = await api("/api/mixed/export-bundle", {
            method: "POST",
            body: JSON.stringify({ settings: collectMixedSettings(), key: currentLiveKey() }),
          });
          if (!res.cancelled) toast(`Exported ${(res.files || []).length} files to ${res.dir}`);
        } catch (e) { toast(e.message, true); }
      });
    }

    // Builder Studio
    $("bProtoTabs").querySelectorAll("button").forEach((b) => {
      b.addEventListener("click", () => setBuilderProto(b.dataset.proto));
    });
    $("bOutTabs").querySelectorAll("button").forEach((b) => {
      b.addEventListener("click", () => {
        state.builderOutKey = b.dataset.bout;
        $("bOutTabs").querySelectorAll("button").forEach((x) => x.classList.toggle("active", x === b));
        renderBuilderOutput();
      });
    });
    $("bBuildBtn").addEventListener("click", async () => {
      try {
        const res = await api("/api/builder/build", { method: "POST", body: JSON.stringify(collectBuilderSpec()) });
        state.builderOut = res.output;
        renderBuilderOutput();
        toast("Built protocol configs ✓");
        openResultModal({
          title: state.lang === "en" ? "UDP / QUIC Server Built ✓" : "سرور UDP / QUIC ساخته شد ✓",
          summary: `${res.output.custom_node.protocol.toUpperCase()} · ${res.output.custom_node.name}`,
          filename: `${state.builderProto}-node.txt`,
          text: res.output.share_link || res.output[state.builderOutKey] || "",
          links: res.server_links || [],
        });
      } catch (e) { toast(e.message, true); }
    });
    $("bAddBtn").addEventListener("click", async () => {
      try {
        const res = await api("/api/builder/add", { method: "POST", body: JSON.stringify(collectBuilderSpec()) });
        state.builderOut = res.output;
        renderBuilderOutput();
        await loadCustomNodes();
        await generateMixed(false);
        toast(`Added & activated: ${res.node.name} ✓`);
        openResultModal({
          title: state.lang === "en" ? "Server Built & Added to Pool ✓" : "سرور ساخته و به استودیو اضافه شد ✓",
          summary: `${res.node.protocol.toUpperCase()} · ${res.node.name}`,
          filename: `${state.builderProto}-node.txt`,
          text: res.output.share_link || "",
          links: res.server_links || [],
        });
      } catch (e) { toast(e.message, true); }
    });
    $("bImportBtn").addEventListener("click", () => {
      const uri = $("bImportUri").value.trim();
      if (!uri) return;
      try {
        let authorityHop = "";
        let rawForUrl = uri;
        const hopMatch = uri.match(/^([a-zA-Z0-9+.-]+:\/\/(?:[^/?#@]*@)?(?:\[[^\]]+\]|[^/?#:]+)):([0-9][0-9,\-]+)([/?#].*)?$/);
        if (hopMatch && (hopMatch[2].includes(",") || hopMatch[2].includes("-"))) {
          const primaryPort = hopMatch[2].match(/^\d+/)?.[0] || "443";
          authorityHop = hopMatch[2];
          rawForUrl = `${hopMatch[1]}:${primaryPort}${hopMatch[3] || ""}`;
        }
        const u = new URL(rawForUrl);
        const proto = u.protocol.replace(":", "").toLowerCase();
        if (proto === "hy2" || proto === "hysteria2") setBuilderProto("hysteria2");
        else if (proto === "hysteria" || proto === "hy") setBuilderProto("hysteria");
        else if (proto === "tuic") setBuilderProto("tuic");
        else return toast("Use hysteria2://, hysteria://, or tuic://", true);
        $("bHost").value = u.hostname.replace(/^\[|\]$/g, "");
        $("bPort").value = u.port || "443";
        $("bName").value = decodeURIComponent(u.hash.replace(/^#/, ""));
        if (proto === "tuic") {
          $("bUuid").value = decodeURIComponent(u.username);
          $("bPassword").value = decodeURIComponent(u.password);
          $("bCc").value = u.searchParams.get("congestion_control") || "bbr";
          $("bUdpMode").value = u.searchParams.get("udp_relay_mode") || "native";
        } else {
          $("bPassword").value = decodeURIComponent(u.username) || u.searchParams.get("auth") || "";
          $("bHop").value = u.searchParams.get("mport") || authorityHop || "";
          $("bObfs").value = u.searchParams.get("obfs") || "";
          $("bObfsPw").value = u.searchParams.get("obfs-password") || u.searchParams.get("obfsParam") || "";
          $("bUp").value = u.searchParams.get("up") || u.searchParams.get("upmbps") || "50";
          $("bDown").value = u.searchParams.get("down") || u.searchParams.get("downmbps") || "100";
        }
        $("bSni").value = u.searchParams.get("sni") || u.searchParams.get("peer") || "";
        $("bAlpn").value = u.searchParams.get("alpn") || "";
        $("bInsecure").checked = u.searchParams.get("insecure") === "1" || u.searchParams.get("allow_insecure") === "1";
        $("bBuildBtn").click();
      } catch (e) { toast("Invalid URI: " + e.message, true); }
    });
    $("bCopyOutBtn").addEventListener("click", () => {
      if (state.builderOut) copyText(state.builderOut[state.builderOutKey] || "");
    });
    if ($("bCopyShareLinkBtn")) {
      $("bCopyShareLinkBtn").addEventListener("click", () => {
        if ($("bShareLinkInput").value) copyText($("bShareLinkInput").value);
      });
    }
    if ($("bQuickDlBtn")) {
      $("bQuickDlBtn").addEventListener("click", () => {
        if (!state.builderOut) return;
        const ext = state.builderOutKey === "singbox_json" ? "json" : state.builderOutKey === "share_link" ? "txt" : "yaml";
        instantDownload(`${state.builderProto}-node.${ext}`, state.builderOut[state.builderOutKey] || "");
      });
    }
    $("bSaveOutBtn").addEventListener("click", () => {
      if (!state.builderOut) return;
      const ext = state.builderOutKey === "singbox_json" ? "json" : state.builderOutKey === "share_link" ? "txt" : "yaml";
      saveNative(`${state.builderProto}-node.${ext}`, state.builderOut[state.builderOutKey] || "");
    });

    // Latency Filter Chips
    if ($("latFilterBar")) {
      $("latFilterBar").querySelectorAll("[data-lfilter]").forEach((b) => {
        b.addEventListener("click", () => {
          state.latFilter = b.dataset.lfilter;
          $("latFilterBar").querySelectorAll("[data-lfilter]").forEach((x) => x.classList.toggle("active", x === b));
          renderLatencyRows();
        });
      });
    }
    $("mixWarnBadge").addEventListener("click", () => {
      $("mixValidationDetails").hidden = !$("mixValidationDetails").hidden;
    });
    $("mixPreviewFilter").addEventListener("input", applyPreviewFilter);
    $("mixWrapBtn").addEventListener("click", () => { $("mixPreview").classList.toggle("wrap"); });

    $("mixedQuickSetupBtn").addEventListener("click", async () => {
      setStatus("busy", "Auto Setup…");
      try {
        if (!currentLiveKey()) {
          try {
            const r = await api("/api/masque/register", { method: "POST", body: "{}" });
            renderApiChips(r.api_chips);
          } catch (_) {
            await api("/api/masque/list-import", { method: "POST", body: "{}" });
            toast("API rate-limited; imported from public list");
          }
          await loadVault();
        }
        await fetchLantern(true);
        await generateMixed(true);
        toast("Auto Setup Complete ✓");
      } catch (e) {
        toast(e.message, true);
        setStatus("err", "Setup error");
      }
    });

    $("mixSubCopyBtn").addEventListener("click", () => copyText($("mixSubUrl").value));
    $("mixCopyOutBtn").addEventListener("click", () => copyText(state.mixOut.text));
    $("mixSaveOutBtn").addEventListener("click", () => saveNative(`echelon-mixed.${state.mixOut.ext}`, state.mixOut.text));

    // MASQUE Studio
    $("mRegisterBtn").addEventListener("click", async () => {
      $("mRegisterBtn").disabled = true;
      setStatus("busy", "Registering MASQUE key…");
      try {
        const res = await api("/api/masque/register", { method: "POST", body: "{}" });
        renderApiChips(res.api_chips);
        await loadVault();
        await generateMasque();
        toast("MASQUE Key Registered ✓");
        setStatus("ok", t("ready"));
        openResultModal({
          title: state.lang === "en" ? "MASQUE Key & Servers Ready ✓" : "کلید و سرورهای MASQUE ساخته شدند ✓",
          summary: (state.masqueOut && state.masqueOut.summary) || "MASQUE Ready",
          filename: `masque-config.${(state.masqueOut && state.masqueOut.ext) || "txt"}`,
          text: (state.masqueOut && state.masqueOut.text) || "",
          links: state.masqueLinks,
        });
      } catch (e) {
        toast(e.message, true);
        setStatus("err", "Register failed");
      } finally {
        $("mRegisterBtn").disabled = false;
      }
    });

    $("mListImportBtn").addEventListener("click", async () => {
      try {
        await api("/api/masque/list-import", { method: "POST", body: "{}" });
        await loadVault();
        await generateMasque();
        toast("Imported from list ✓");
        openResultModal({
          title: state.lang === "en" ? "MASQUE Key Imported from List ✓" : "کلید MASQUE از لیست دریافت شد ✓",
          summary: (state.masqueOut && state.masqueOut.summary) || "MASQUE Ready",
          filename: `masque-config.${(state.masqueOut && state.masqueOut.ext) || "txt"}`,
          text: (state.masqueOut && state.masqueOut.text) || "",
          links: state.masqueLinks,
        });
      } catch (e) { toast(e.message, true); }
    });
    if ($("mQuickDlBtn")) {
      $("mQuickDlBtn").addEventListener("click", () => {
        if (state.masqueOut && state.masqueOut.text) {
          instantDownload(`masque-config.${state.masqueOut.ext || "txt"}`, state.masqueOut.text);
        }
      });
    }
    if ($("lDlLinksBtn")) {
      $("lDlLinksBtn").addEventListener("click", safeAsync(async () => {
        const res = await fetch("/sub?mode=lantern&format=links" + subTokenParam());
        if (!res.ok) return toast(`Download failed (HTTP ${res.status})`, true);
        instantDownload("lantern-links.txt", await res.text());
      }));
    }
    if ($("lDlSbBtn")) {
      $("lDlSbBtn").addEventListener("click", safeAsync(async () => {
        const res = await fetch("/sub?mode=lantern&format=singbox" + subTokenParam());
        if (!res.ok) return toast(`Download failed (HTTP ${res.status})`, true);
        instantDownload("lantern-singbox.json", await res.text());
      }));
    }
    if ($("idCreateBtn")) $("idCreateBtn").addEventListener("click", createIdentity);
    if ($("idRefreshListBtn")) $("idRefreshListBtn").addEventListener("click", loadIdentities);
    if ($("resultModalClose")) $("resultModalClose").addEventListener("click", () => { $("resultModal").hidden = true; });
    if ($("resultModal")) $("resultModal").addEventListener("click", (e) => { if (e.target === $("resultModal")) $("resultModal").hidden = true; });
    if ($("resultModalDlBtn")) $("resultModalDlBtn").addEventListener("click", () => { if (state.resultCtx) instantDownload(state.resultCtx.filename, state.resultCtx.text); });
    if ($("resultModalSaveAsBtn")) $("resultModalSaveAsBtn").addEventListener("click", () => { if (state.resultCtx) saveNative(state.resultCtx.filename, state.resultCtx.text); });
    if ($("resultModalCopyLinksBtn")) $("resultModalCopyLinksBtn").addEventListener("click", () => {
      if (state.resultCtx && state.resultCtx.links && state.resultCtx.links.length) {
        copyText(state.resultCtx.links.map((x) => x.link).join("\n"));
      }
    });
    if ($("resultModalCopyOutBtn")) $("resultModalCopyOutBtn").addEventListener("click", () => { if (state.resultCtx && state.resultCtx.text) copyText(state.resultCtx.text); });
    if ($("resultModalAssignBtn")) {
      $("resultModalAssignBtn").addEventListener("click", safeAsync(async () => {
        const uid = $("resultModalUserSelect") ? $("resultModalUserSelect").value : "";
        if (!uid) return;
        await api(`/api/identities/${encodeURIComponent(uid)}/update`, {
          method: "POST",
          body: JSON.stringify({ mixed_settings: collectMixedSettings() }),
        });
        await api(`/api/identities/${encodeURIComponent(uid)}/compile`, { method: "POST", body: "{}" });
        await loadIdentities();
        toast("Compiled & published to user identity ✓");
      }));
    }

    $("mOpenFileBtn").addEventListener("click", safeAsync(async () => {
      const res = await api("/api/native/open-file", { method: "POST", body: "{}" });
      if (res.cancelled) return;
      if (res.content) {
        await api("/api/masque/import-json", { method: "POST", body: JSON.stringify({ json_text: res.content }) });
        await loadVault();
        await generateMasque();
        toast("Imported JSON file ✓");
      }
    }));

    $("mPasteBox").addEventListener("input", async () => {
      const txt = $("mPasteBox").value.trim();
      if (!txt) return;
      try {
        await api("/api/masque/import-json", { method: "POST", body: JSON.stringify({ json_text: txt }) });
        $("mPasteBox").value = "";
        await loadVault();
        await generateMasque();
        toast("Key imported ✓");
      } catch (_) {}
    });

    $("mVaultSelect").addEventListener("change", safeAsync(async () => {
      const id = $("mVaultSelect").value;
      if (!id) return;
      const res = await api("/api/vault/select", { method: "POST", body: JSON.stringify({ id }) });
      fillKeyFields(res.key);
      await generateMasque();
    }));

    $("mVaultSaveBtn").addEventListener("click", safeAsync(async () => {
      const k = currentLiveKey();
      if (!k || !k.private_key || !k.endpoint_pub_key || !k.ipv4) return toast("Fill key fields first", true);
      await api("/api/vault", { method: "POST", body: JSON.stringify({ ...k, id: "", label: k.label || "Manual Key" }) });
      await loadVault();
      toast("Saved to Vault ✓");
    }));

    $("mVaultRenameBtn").addEventListener("click", safeAsync(async () => {
      const id = $("mVaultSelect").value;
      if (!id) return;
      const label = await askInputModal("Enter new label for this key:", state.activeKey ? state.activeKey.label : "");
      if (!label || !label.trim()) return;
      await api("/api/vault/rename", { method: "POST", body: JSON.stringify({ id, label }) });
      await loadVault();
      toast("Renamed ✓");
    }));

    $("mVaultExportBtn").addEventListener("click", safeAsync(async () => {
      const id = $("mVaultSelect").value;
      if (!id) return;
      const res = await api(`/api/vault/${encodeURIComponent(id)}/export`);
      await saveNative(`usque-${id.slice(0, 8)}.json`, JSON.stringify(res.usque, null, 2));
    }));

    attachHoldToConfirm($("mVaultDeleteBtn"), safeAsync(async () => {
      const id = $("mVaultSelect").value;
      if (!id) return;
      await api("/api/vault/" + encodeURIComponent(id), { method: "DELETE" });
      await loadVault();
      await generateMasque();
    }), 850);

    $("mRerollBtn").addEventListener("click", safeAsync(async () => {
      const res = await api("/api/masque/reroll", { method: "POST", body: "{}" });
      state.randomSeed = res.random_seed;
      await generateMasque();
      toast("Re-rolled random IPs 🎲");
    }));

    $("mClearPinnedBtn").addEventListener("click", safeAsync(async () => {
      state.pinnedEndpoints = [];
      renderPinnedStatus();
      await generateMasque();
      await generateMixed();
      toast("Cleared pinned IPs");
    }));

    let masqueMixTimer = 0;
    const queueMixedFromMasque = () => {
      clearTimeout(masqueMixTimer);
      masqueMixTimer = setTimeout(() => { generateMixed(false); }, 350);
    };
    ["mPrivKey", "mPubKey", "mIpv4", "mIpv6", "mNodeName", "mMtu", "mKeepAlive"].forEach((id) => {
      $(id).addEventListener("input", () => { generateMasque().catch(() => {}); queueMixedFromMasque(); });
    });
    ["mMode", "mCount", "mRegion", "mEndpoint", "mPort", "mSni", "mDns", "mWithV6", "mFragment", "mL4", "mGeoSource", "mHdMode", "mMahsaFmt", "mNoise", "mFingerprint"].forEach((id) => {
      if (!$(id)) return;
      $(id).addEventListener("change", () => {
        if (id === "mSni" && $("mCustomSni")) $("mCustomSni").value = "";
        generateMasque().catch(() => {});
        updateTopology();
        queueMixedFromMasque();
      });
    });
    if ($("mCustomSni")) {
      $("mCustomSni").addEventListener("input", () => {
        generateMasque().catch(() => {});
        updateTopology();
        queueMixedFromMasque();
      });
    }
    if ($("mixWhiteSniChips")) {
      $("mixWhiteSniChips").querySelectorAll("[data-wsni]").forEach((b) => {
        b.addEventListener("click", () => {
          if ($("mCustomSni")) $("mCustomSni").value = "";
          if ($("mSni")) $("mSni").value = b.dataset.wsni;
          generateMixed(false);
          generateMasque().catch(() => {});
        });
      });
    }
    if ($("mixWhitePortChips")) {
      $("mixWhitePortChips").querySelectorAll("[data-wport]").forEach((b) => {
        b.addEventListener("click", () => {
          if ($("mPort")) $("mPort").value = b.dataset.wport;
          generateMixed(false);
          generateMasque().catch(() => {});
        });
      });
    }
    if ($("bWhitePortsBar")) {
      $("bWhitePortsBar").querySelectorAll("[data-bport]").forEach((b) => {
        b.addEventListener("click", () => {
          if ($("bPort")) $("bPort").value = b.dataset.bport;
        });
      });
    }
    let lastSniScan = null;
    async function runSniPortScan() {
      const btn = $("scanSniPortsBtn");
      const latBtn = $("latScanSniPortsBtn");
      if (btn) btn.disabled = true;
      if (latBtn) latBtn.disabled = true;
      setStatus("busy", "Scanning Cloudflare White SNIs & Ports…");
      try {
        const res = await api("/api/masque/scan-sni-ports", {
          method: "POST",
          body: JSON.stringify({ mode: $("mMode") ? $("mMode").value : "h2", ...getProbeModeFlags() }),
        });
        lastSniScan = res;
        setSubPane("mixedSubNav", "tab-mixed", "sni");
        if ($("sniPortScanCard")) {
          $("sniPortScanCard").hidden = false;
          $("sniPortScanCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
        if ($("sniPortScanSummary")) $("sniPortScanSummary").textContent = res.summary || "";
        if ($("sniScanPortsGrid")) {
          $("sniScanPortsGrid").innerHTML = (res.ports || []).map((p) => {
            const cls = p.h2_ok ? "ok" : "fail";
            return `<div class="sni-scan-card ${cls}">
              <div class="row" style="justify-content:space-between">
                <strong class="mono">:${esc(p.port)} ${p.white_https ? "🛡️ White" : ""}</strong>
                <span class="lat-ms ${p.h2_ok ? "good" : "bad"}">${p.h2_ok ? `H2 ${p.h2_ms}ms` : "Fail"}</span>
              </div>
              <div class="row" style="justify-content:space-between">
                <span class="muted small mono">${p.h3_ok ? `H3 QUIC ${p.h3_ms}ms` : "H3 Filtered"}</span>
                <button class="btn sm" data-apply-wport="${esc(p.port)}" type="button">${state.lang === "en" ? "Apply" : "اعمال"}</button>
              </div>
            </div>`;
          }).join("");
          $("sniScanPortsGrid").querySelectorAll("[data-apply-wport]").forEach((b) => {
            b.addEventListener("click", () => {
              if ($("mPort")) $("mPort").value = b.dataset.applyWport;
              generateMixed(false);
              toast(`Port :${b.dataset.applyWport} applied ✓`);
            });
          });
        }
        if ($("sniScanListGrid")) {
          $("sniScanListGrid").innerHTML = (res.snis || []).map((s) => {
            const cls = s.ok ? "ok" : "fail";
            return `<div class="sni-scan-card ${cls}">
              <div class="row" style="justify-content:space-between">
                <strong class="mono small" style="overflow:hidden;text-overflow:ellipsis">${esc(s.sni)}</strong>
                <span class="badge">${esc(s.tier || "")}</span>
              </div>
              <div class="row" style="justify-content:space-between">
                <span class="lat-ms ${s.ok ? "good" : "bad"}">${s.ok ? `${s.rtt_ms}ms · ${s.status}` : s.status}</span>
                ${s.ok ? `<button class="btn sm" data-apply-wsni="${esc(s.sni)}" type="button">${state.lang === "en" ? "Apply" : "اعمال"}</button>` : ""}
              </div>
            </div>`;
          }).join("");
          $("sniScanListGrid").querySelectorAll("[data-apply-wsni]").forEach((b) => {
            b.addEventListener("click", () => {
              if ($("mCustomSni")) $("mCustomSni").value = "";
              if ($("mSni")) {
                const hasOpt = Array.from($("mSni").options).some((o) => o.value === b.dataset.applyWsni);
                if (hasOpt) $("mSni").value = b.dataset.applyWsni;
                else if ($("mCustomSni")) $("mCustomSni").value = b.dataset.applyWsni;
              }
              generateMixed(false);
              toast(`SNI ${b.dataset.applyWsni} applied ✓`);
            });
          });
        }
        toast(res.summary || "SNI & White Port Scan Complete ✓", !res.ok);
        setStatus("ok", t("ready"));
      } catch (e) {
        toast(e.message, true);
        setStatus("err", "SNI scan failed");
      } finally {
        if (btn) btn.disabled = false;
        if (latBtn) latBtn.disabled = false;
      }
    }
    if ($("scanSniPortsBtn")) $("scanSniPortsBtn").addEventListener("click", runSniPortScan);
    if ($("rescanSniPortsBtn")) $("rescanSniPortsBtn").addEventListener("click", runSniPortScan);
    if ($("latScanSniPortsBtn")) $("latScanSniPortsBtn").addEventListener("click", () => { switchTab("mixed"); runSniPortScan(); });
    if ($("closeSniScanBtn")) $("closeSniScanBtn").addEventListener("click", () => { if ($("sniPortScanCard")) $("sniPortScanCard").hidden = true; });
    if ($("applyBestWhiteBtn")) {
      $("applyBestWhiteBtn").addEventListener("click", () => {
        if (!lastSniScan) return;
        if (lastSniScan.best_port && $("mPort")) $("mPort").value = String(lastSniScan.best_port);
        if (lastSniScan.best_sni && $("mSni")) {
          if ($("mCustomSni")) $("mCustomSni").value = "";
          const hasOpt = Array.from($("mSni").options).some((o) => o.value === lastSniScan.best_sni);
          if (hasOpt) $("mSni").value = lastSniScan.best_sni;
          else if ($("mCustomSni")) $("mCustomSni").value = lastSniScan.best_sni;
        }
        generateMixed(true);
        toast(`Applied best white combo: :${lastSniScan.best_port} + ${lastSniScan.best_sni} ✓`);
      });
    }

    if ($("mCopyAetherBtn")) {
      $("mCopyAetherBtn").addEventListener("click", () => {
        const links = state.aetherLinks || [];
        if (!links.length) { toast("Generate a MASQUE key first", true); return; }
        copyText(links.join("\n"));
      });
    }
    $("mCopyOutBtn").addEventListener("click", () => copyText(state.masqueOut.text));
    $("mSaveOutBtn").addEventListener("click", () => saveNative(`masque-${state.client}.${state.masqueOut.ext}`, state.masqueOut.text));

    // Lantern Live
    $("lFetchBtn").addEventListener("click", () => fetchLantern(false));
    $("lRefreshBtn").addEventListener("click", () => fetchLantern(true));
    if ($("lSourceBar")) {
      $("lSourceBar").querySelectorAll("[data-lsource]").forEach((b) => {
        b.addEventListener("click", () => {
          state.lanternSource = b.dataset.lsource || "all";
          $("lSourceBar").querySelectorAll("[data-lsource]").forEach((x) => x.classList.toggle("active", x === b));
          fetchLantern(true, state.lanternSource);
        });
      });
    }
    if ($("lRenewAccountBtn")) {
      $("lRenewAccountBtn").addEventListener("click", async () => {
        try {
          const r = await api("/api/lantern/renew-account", { method: "POST", body: "{}" });
          toast(`Renewed Lantern identity (userId=${r.user_id || "?"}) ✓`);
          await fetchLantern(true, state.lanternSource);
        } catch (e) { toast(e.message, true); }
      });
    }
    if ($("lPingLanternBtn")) {
      $("lPingLanternBtn").addEventListener("click", () => {
        switchTab("latency");
        setSubPane("latencySubNav", "tab-latency", "scanner");
        state.latFilter = "lantern";
        $("latFilterBar")?.querySelectorAll("[data-lfilter]").forEach((x) => x.classList.toggle("active", x.dataset.lfilter === "lantern"));
        runLatency();
      });
    }
    $("lSelectAllBtn").addEventListener("click", () => {
      if (state.lantern && state.lantern.entries) {
        state.lantern.entries.forEach((e) => state.selectedLanternTags.add(e.tag));
        renderLanternCards();
      }
    });
    $("lClearSelBtn").addEventListener("click", () => {
      state.selectedLanternTags.clear();
      renderLanternCards();
    });
    $("lCopySubBtn").addEventListener("click", () => copyText($("lSubUrl").textContent));
    $("lCopySingboxBtn").addEventListener("click", safeAsync(async () => {
      const res = await fetch("/sub?mode=lantern&format=singbox" + subTokenParam());
      if (!res.ok) return toast(`Fetch failed (HTTP ${res.status})`, true);
      await copyText(await res.text());
    }));
    document.querySelectorAll("[data-lclient]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sub = $("lSubUrl").textContent;
        const prof = baseOrigin() + "/sub?mode=lantern&format=singbox" + subTokenParam();
        const c = btn.dataset.lclient;
        let deep = sub;
        if (c === "v2rayng") deep = "v2rayng://install-sub?url=" + encodeURIComponent(sub) + "&name=Lantern";
        else if (c === "hiddify") deep = "hiddify://import/" + sub + "#Lantern";
        else if (c === "happ") deep = "happ://add/" + sub;
        else if (c === "karing") deep = "karing://install-config?url=" + encodeURIComponent(sub) + "&name=Lantern";
        else if (c === "singbox") deep = "sing-box://import-remote-profile?url=" + encodeURIComponent(prof) + "&name=Lantern";
        window.location.href = deep;
      });
    });

    // Latency, Scanner, Trace, 204 Suite, Psiphon & IP-Leak Audit
    $("runLatencyBtn").addEventListener("click", runLatency);
    if ($("latReloadPingBtn")) $("latReloadPingBtn").addEventListener("click", runLatency);
    if ($("latReloadScanBtn")) $("latReloadScanBtn").addEventListener("click", runMasqueScan);
    if ($("run204SuiteBtn")) $("run204SuiteBtn").addEventListener("click", () => { setSubPane("latencySubNav", "tab-latency", "audit"); run204Suite(); });
    if ($("conn204RunBtn")) $("conn204RunBtn").addEventListener("click", run204Suite);
    if ($("conn204ReloadBtn")) $("conn204ReloadBtn").addEventListener("click", run204Suite);
    if ($("runIpLeakAuditBtn")) $("runIpLeakAuditBtn").addEventListener("click", () => { setSubPane("latencySubNav", "tab-latency", "audit"); runIpLeakAudit(); });
    if ($("auditRunCardBtn")) $("auditRunCardBtn").addEventListener("click", runIpLeakAudit);
    if ($("auditReloadBtn")) $("auditReloadBtn").addEventListener("click", runIpLeakAudit);
    if ($("auditUseVpnBtn")) {
      $("auditUseVpnBtn").addEventListener("click", () => {
        const p = vpnState.status?.mixed_port || 17890;
        if ($("auditHop1Port")) $("auditHop1Port").value = p;
        toast(`Set Hop 1 to Echelon VPN port :${p}`);
      });
    }
    if ($("psiphonDetectBtn")) $("psiphonDetectBtn").addEventListener("click", detectPsiphon);
    if ($("psiphonProbeBtn")) $("psiphonProbeBtn").addEventListener("click", probePsiphon);
    if ($("psiphonStartBtn")) $("psiphonStartBtn").addEventListener("click", startPsiphonBridge);
    if ($("psiphonStopBtn")) $("psiphonStopBtn").addEventListener("click", stopPsiphonBridge);
    if ($("exitCandidatesReloadBtn")) $("exitCandidatesReloadBtn").addEventListener("click", probeExitCandidates);
    $("runScanBtn").addEventListener("click", runMasqueScan);
    $("runTraceBtn").addEventListener("click", () => { setSubPane("latencySubNav", "tab-latency", "audit"); runTrace(); });
    if ($("traceReloadBtn")) $("traceReloadBtn").addEventListener("click", runTrace);
    if ($("runDeepCheckBtn")) $("runDeepCheckBtn").addEventListener("click", () => { setSubPane("latencySubNav", "tab-latency", "audit"); runDeepCheck(); });
    if ($("deepCheckReloadBtn")) $("deepCheckReloadBtn").addEventListener("click", runDeepCheck);
    if ($("autoOptimizeBtn")) $("autoOptimizeBtn").addEventListener("click", runAutoOptimize);
    if ($("exportLatCsvBtn")) $("exportLatCsvBtn").addEventListener("click", exportLatCsv);
    if ($("mixCoreVerifyBtn")) $("mixCoreVerifyBtn").addEventListener("click", verifyCurrentOutputWithCore);
    if ($("mixLiveTestBtn")) $("mixLiveTestBtn").addEventListener("click", runLiveTunnelTest);
    if ($("mixEnableLanBtn")) {
      $("mixEnableLanBtn").addEventListener("click", safeAsync(async () => {
        if (!state.settings) return;
        const next = { ...state.settings, lan_share: true };
        const res = await api("/api/settings", { method: "POST", body: JSON.stringify(next) });
        state.settings = res.settings;
        if ($("sLanShare")) $("sLanShare").checked = true;
        toast(state.lang === "en"
          ? "LAN Share enabled ✓ — Restart app to generate QR with LAN IP"
          : "LAN Share فعال شد ✓ — برنامه را ری‌استارت کنید تا QR با IP شبکه ساخته شود");
      }));
    }
    if ($("sDetectCoresBtn")) $("sDetectCoresBtn").addEventListener("click", detectCores);
    detectCores();
    $("pinTop3Btn").addEventListener("click", safeAsync(async () => {
      state.pinnedEndpoints = state.lastScanResults.slice(0, 3).map((r) => ({
        server: r.host,
        port: String(r.port),
        prefix: `Pinned (${r.latency_ms}ms)`,
        latency_ms: r.latency_ms,
      }));
      renderPinnedStatus();
      await generateMasque();
      await generateMixed();
      refreshVpnStatus();
      toast(`Pinned ${state.pinnedEndpoints.length} fastest MASQUE IPs ✓`);
    }));

    $("importExtSubBtn").addEventListener("click", async () => {
      const url = $("extSubUrlInput").value.trim();
      if (!url) return;
      const use_active_vpn = !!($("extSubViaVpnChk") && $("extSubViaVpnChk").checked);
      try {
        const res = await api("/api/custom/import-sub", { method: "POST", body: JSON.stringify({ url, use_active_vpn }) });
        $("extSubUrlInput").value = "";
        await loadCustomNodes();
        await refreshVpnStatus();
        toast(`Imported ${res.added} node(s) from subscription ✓`);
      } catch (e) { toast(e.message, true); }
    });

    $("addCustomBtn").addEventListener("click", safeAsync(async () => {
      const links = $("customLinksInput").value.trim();
      if (!links) return;
      const res = await api("/api/custom", { method: "POST", body: JSON.stringify({ links }) });
      $("customLinksInput").value = "";
      await loadCustomNodes();
      toast(`Added ${res.added} node(s)`);
    }));

    // Settings, Backup & Diagnostics
    if ($("sGenTokenBtn")) {
      $("sGenTokenBtn").addEventListener("click", () => {
        const arr = new Uint8Array(12);
        crypto.getRandomValues(arr);
        $("sSubToken").value = Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
      });
    }
    if ($("sTheme")) {
      $("sTheme").addEventListener("change", (e) => applyTheme(e.target.value));
    }
    if ($("sAppearance")) {
      $("sAppearance").addEventListener("change", (e) => applyAppearance(e.target.value));
    }
    if ($("sLang")) {
      $("sLang").addEventListener("change", (e) => applyLang(e.target.value));
    }
    if ($("sUiScale")) {
      $("sUiScale").addEventListener("change", (e) => applyUiScale(e.target.value));
    }
    $("saveSettingsBtn").addEventListener("click", safeAsync(async () => {
      const next = {
        ...state.settings,
        theme: $("sTheme").value,
        appearance: $("sAppearance") ? $("sAppearance").value : (state.appearance || "liquid_glass"),
        ui_scale: $("sUiScale") ? $("sUiScale").value : "auto",
        lang: $("sLang").value,
        port: parseInt($("sPort").value, 10) || 8787,
        auto_refresh_mins: parseInt($("sAutoRefresh").value, 10) || 0,
        lantern_source: $("sLanternSource") ? $("sLanternSource").value : "all",
        custom_lantern_url: $("sCustomLanternUrl") ? ($("sCustomLanternUrl").value.trim() || null) : null,
        sub_token: $("sSubToken") ? ($("sSubToken").value.trim() || null) : null,
        core_bin_dir: $("sCoreBinDir") ? ($("sCoreBinDir").value.trim() || null) : null,
        lan_share: $("sLanShare").checked,
        close_to_tray: $("sCloseTray").checked,
        autostart: $("sAutostart").checked,
        direct_probe_bypass: $("sDirectProbe") ? $("sDirectProbe").checked : true,
        harsh_network_mode: $("sHarshMode") ? $("sHarshMode").checked : true,
      };
      const res = await api("/api/settings", { method: "POST", body: JSON.stringify(next) });
      state.settings = res.settings;
      applyTheme(state.settings.theme);
      applyAppearance(state.settings.appearance || "liquid_glass");
      applyUiScale(state.settings.ui_scale || "auto");
      applyLang(state.settings.lang);
      updateSubUrls();
      toast("Settings Saved ✓");
    }));

    $("openDataDirBtn").addEventListener("click", () => api("/api/native/open-data-dir", { method: "POST", body: "{}" }));
    if ($("sRefreshDiagBtn")) $("sRefreshDiagBtn").addEventListener("click", () => loadDiagnostics().then(() => toast("Diagnostics refreshed ✓")));
    attachHoldToConfirm($("clearAuditBtn"), safeAsync(async () => {
      await api("/api/audit/clear", { method: "POST", body: "{}" });
      await loadDiagnostics();
      toast("Audit log cleared");
    }), 850);
    $("backupExportBtn").addEventListener("click", safeAsync(async () => {
      const res = await api("/api/backup/export");
      await saveNative("echelon-backup.json", JSON.stringify(res.backup, null, 2));
    }));
    $("backupImportBtn").addEventListener("click", async () => {
      const res = await api("/api/native/open-file", { method: "POST", body: "{}" });
      if (res.cancelled || !res.content) return;
      try {
        const backup = JSON.parse(res.content);
        await api("/api/backup/import", { method: "POST", body: JSON.stringify(backup) });
        const [sNew, msNew] = await Promise.all([api("/api/settings"), api("/api/mixed/settings")]);
        if (sNew && sNew.settings) {
          state.settings = sNew.settings;
          applyLang(state.settings.lang || "fa");
          applyTheme(state.settings.theme || "dark");
          applyAppearance(state.settings.appearance || "liquid_glass");
          applyUiScale(state.settings.ui_scale || "auto");
          if ($("sPort")) $("sPort").value = state.settings.port || 8787;
          if ($("sAutoRefresh")) $("sAutoRefresh").value = state.settings.auto_refresh_mins ?? 15;
          if ($("sLanternSource")) $("sLanternSource").value = state.settings.lantern_source || "all";
          if ($("sCustomLanternUrl")) $("sCustomLanternUrl").value = state.settings.custom_lantern_url || "";
          if ($("sSubToken")) $("sSubToken").value = state.settings.sub_token || "";
          if ($("sCoreBinDir")) $("sCoreBinDir").value = state.settings.core_bin_dir || "";
          if ($("sLanShare")) $("sLanShare").checked = !!state.settings.lan_share;
          if ($("sCloseTray")) $("sCloseTray").checked = !!state.settings.close_to_tray;
          if ($("sAutostart")) $("sAutostart").checked = !!state.settings.autostart;
          syncProbeModeUi(state.settings.direct_probe_bypass !== false, state.settings.harsh_network_mode !== false, null);
          if ($("sCloseTray")) $("sCloseTray").checked = !!state.settings.close_to_tray;
          if ($("sAutostart")) $("sAutostart").checked = !!state.settings.autostart;
        }
        await Promise.all([loadVault(), loadCustomNodes(), loadProfiles(), loadSnapshots(), loadIdentities(), loadChainedSubs()]);
        if (msNew && msNew.settings) {
          applyMixedSettingsToUI(msNew.settings);
        }
        updateTopology();
        updateSubUrls();
        await generateMixed(false);
        refreshVpnStatus();
        toast("Backup Restored ✓");
      } catch (e) { toast("Invalid backup file: " + e.message, true); }
    });
    if ($("runSelfTestBtn")) {
      $("runSelfTestBtn").addEventListener("click", runR7SelfTest);
    }
    $("exportDiagBtn").addEventListener("click", safeAsync(async () => {
      const diag = await api("/api/diagnostics");
      await saveNative("echelon-diagnostics.json", JSON.stringify(diag, null, 2));
    }));

    // Drag & Drop .json / .txt anywhere on the window
    document.addEventListener("dragover", (e) => { e.preventDefault(); $("dropOverlay").hidden = false; });
    document.addEventListener("dragleave", (e) => { if (e.target === $("dropOverlay")) $("dropOverlay").hidden = true; });
    document.addEventListener("drop", async (e) => {
      e.preventDefault();
      $("dropOverlay").hidden = true;
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (!f) return;
      const text = await f.text();
      if (f.name.endsWith(".json")) {
        try {
          await api("/api/masque/import-json", { method: "POST", body: JSON.stringify({ json_text: text }) });
          await loadVault();
          await generateMasque();
          switchTab("masque");
          toast("Imported key from " + f.name);
        } catch (err) { toast(err.message, true); }
      } else {
        const res = await api("/api/custom", { method: "POST", body: JSON.stringify({ links: text }) });
        await loadCustomNodes();
        switchTab("latency");
        toast(`Imported ${res.added} node(s) from ${f.name}`);
      }
    });

    // Keyboard shortcuts
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeMobileDrawer();
        $("cmdModal").hidden = true;
        $("nodeModal").hidden = true;
        if (activeInputCancel) activeInputCancel();
        else if ($("inputModal")) $("inputModal").hidden = true;
        if ($("resultModal")) $("resultModal").hidden = true;
      }
      if (e.ctrlKey && e.key.toLowerCase() === "k") { e.preventDefault(); openCmdPalette(); }
      if (e.ctrlKey && e.key === "1") { e.preventDefault(); switchTab("vpn"); }
      if (e.ctrlKey && e.key === "2") { e.preventDefault(); switchTab("mixed"); }
      if (e.ctrlKey && e.key === "3") { e.preventDefault(); switchTab("identities"); }
      if (e.ctrlKey && e.key === "4") { e.preventDefault(); switchTab("masque"); }
      if (e.ctrlKey && e.key === "5") { e.preventDefault(); switchTab("lantern"); }
      if (e.ctrlKey && e.key === "6") { e.preventDefault(); switchTab("builder"); }
      if (e.ctrlKey && e.key === "7") { e.preventDefault(); switchTab("latency"); }
      if (e.ctrlKey && e.key === "8") { e.preventDefault(); switchTab("settings"); }
      if (e.ctrlKey && e.key.toLowerCase() === "g") { e.preventDefault(); generateMixed(); }
      if (e.ctrlKey && e.key.toLowerCase() === "r") { e.preventDefault(); fetchLantern(true); }
      if (e.ctrlKey && e.key.toLowerCase() === "t") { e.preventDefault(); switchTab("latency"); runLatency(); }
      if (e.ctrlKey && e.key.toLowerCase() === "s") { e.preventDefault(); saveNative(`echelon-mixed.${state.mixOut.ext}`, state.mixOut.text); }
    });
  }

  // ── v2.2.0 Tactile Physics Motion Engine (10 Micro-Interactions) ──────────
  let lastMotionTrigger = null;
  const reducedMotionMq = () => document.documentElement.dataset.appearance === "static";

  function loadFavServers() {
    try {
      const arr = JSON.parse(localStorage.getItem("echelon_fav_servers") || "[]");
      return new Set(Array.isArray(arr) ? arr : []);
    } catch {
      return new Set();
    }
  }

  function toggleFavoriteServer(name) {
    const favs = loadFavServers();
    let liked = false;
    if (favs.has(name)) {
      favs.delete(name);
    } else {
      favs.add(name);
      liked = true;
    }
    try {
      localStorage.setItem("echelon_fav_servers", JSON.stringify([...favs]));
    } catch {}
    return liked;
  }

  function spawnHeartSparks(btn) {
    if (reducedMotionMq()) return;
    const ring = document.createElement("span");
    ring.className = "lh-ring";
    btn.appendChild(ring);
    setTimeout(() => ring.remove(), 520);
    const angles = [0, 36, 72, 108, 144, 180, 216, 252, 288, 324];
    angles.forEach((deg, idx) => {
      const s = document.createElement("span");
      s.className = "lh-spark";
      const rad = (deg * Math.PI) / 180;
      const dist = (idx % 2 === 0 ? 18 : 13) + Math.random() * 6;
      s.style.setProperty("--sx", `${Math.cos(rad) * dist}px`);
      s.style.setProperty("--sy", `${Math.sin(rad) * dist}px`);
      btn.appendChild(s);
      setTimeout(() => s.remove(), 540);
    });
  }

  function createLiquidHeartBtn(name, onToggle) {
    const favs = loadFavServers();
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "liquid-heart-btn" + (favs.has(name) ? " liked" : "");
    btn.setAttribute("aria-label", favs.has(name) ? `Remove ${name} from favorites` : `Favorite ${name}`);
    btn.innerHTML = `<svg class="lh-svg" viewBox="0 0 24 24" aria-hidden="true"><defs><clipPath id="lhc-${Math.random().toString(36).slice(2, 8)}"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></clipPath></defs><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z" fill="none" stroke="currentColor" stroke-width="1.9"/><rect class="lh-wave" x="0" y="0" width="24" height="24" fill="currentColor" clip-path="none"/></svg>`;
    const clip = btn.querySelector("clipPath");
    const rect = btn.querySelector(".lh-wave");
    if (clip && rect) rect.setAttribute("clip-path", `url(#${clip.id})`);
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const liked = toggleFavoriteServer(name);
      btn.classList.toggle("liked", liked);
      btn.classList.remove("pop");
      void btn.offsetWidth;
      if (liked) {
        btn.classList.add("pop");
        spawnHeartSparks(btn);
      }
      if (onToggle) {
        const favChip = document.querySelector('#vpnSrvFilterBar button[data-vsfilter="Favorites"]');
        if (favChip) favChip.textContent = `♥ Favorites (${loadFavServers().size})`;
        if (vpnState.filter === "Favorites") onToggle();
      }
    });
    return btn;
  }

  function initToggleSquash() {
    document.addEventListener("change", (e) => {
      const inp = e.target;
      if (!inp || inp.type !== "checkbox" || !inp.closest(".chk")) return;
      if (reducedMotionMq()) return;
      inp.classList.remove("toggle-squash-on", "toggle-squash-off");
      void inp.offsetWidth;
      inp.classList.add(inp.checked ? "toggle-squash-on" : "toggle-squash-off");
      setTimeout(() => inp.classList.remove("toggle-squash-on", "toggle-squash-off"), 380);
    });
  }

  function attachHoldToConfirm(btn, onConfirm, durationMs = 850) {
    if (!btn) return;
    let rafId = 0;
    let startTs = 0;
    let fired = false;
    const origText = btn.textContent;

    const reset = () => {
      if (rafId) cancelAnimationFrame(rafId);
      rafId = 0;
      startTs = 0;
      btn.classList.remove("holding", "holding-hot");
      btn.style.setProperty("--hold-p", "0");
      if (!fired && btn.dataset.holdLabel === "active") {
        btn.textContent = origText;
        delete btn.dataset.holdLabel;
      }
    };

    const tick = (now) => {
      const p = Math.min(1, (now - startTs) / durationMs);
      btn.style.setProperty("--hold-p", p.toFixed(3));
      btn.classList.toggle("holding-hot", p >= 0.65);
      if (origText) {
        btn.dataset.holdLabel = "active";
        btn.textContent = `${origText} ${Math.round(p * 100)}%`;
      }
      if (p >= 1 && !fired) {
        fired = true;
        reset();
        btn.textContent = "✓";
        btn.classList.add("confirmed");
        setTimeout(() => {
          btn.classList.remove("confirmed");
          if (origText) btn.textContent = origText;
          delete btn.dataset.holdLabel;
        }, 560);
        onConfirm();
        return;
      }
      rafId = requestAnimationFrame(tick);
    };

    const begin = (e) => {
      if (e.button && e.button !== 0) return;
      fired = false;
      startTs = performance.now();
      btn.classList.add("holding");
      rafId = requestAnimationFrame(tick);
    };

    btn.addEventListener("pointerdown", begin);
    btn.addEventListener("pointerup", reset);
    btn.addEventListener("pointerleave", reset);
    btn.addEventListener("pointercancel", reset);
    btn.addEventListener("keydown", (e) => {
      if ((e.key === " " || e.key === "Enter") && !e.repeat) begin(e);
    });
    btn.addEventListener("keyup", (e) => {
      if (e.key === " " || e.key === "Enter") reset();
    });
  }

  function initMagneticButtons() {
    if (reducedMotionMq()) return;
    const springs = new WeakMap();
    const active = new Set();
    let rafId = 0;

    const getSpring = (el) => {
      let s = springs.get(el);
      if (!s) {
        s = { x: 0, y: 0, tx: 0, ty: 0, vx: 0, vy: 0, s: 1, ts: 1 };
        springs.set(el, s);
      }
      return s;
    };

    const step = () => {
      active.forEach((el) => {
        const sp = getSpring(el);
        const k = 0.22;
        const d = 0.72;
        sp.vx = (sp.vx + (sp.tx - sp.x) * k) * d;
        sp.vy = (sp.vy + (sp.ty - sp.y) * k) * d;
        sp.x += sp.vx;
        sp.y += sp.vy;
        sp.s += (sp.ts - sp.s) * 0.2;
        el.style.setProperty("--mag-x", `${sp.x.toFixed(2)}px`);
        el.style.setProperty("--mag-y", `${sp.y.toFixed(2)}px`);
        el.style.setProperty("--mag-s", sp.s.toFixed(3));
        const inner = el.querySelector(".mag-inner");
        if (inner) {
          inner.style.transform = `translate3d(${(sp.x * 0.4).toFixed(2)}px, ${(sp.y * 0.4).toFixed(2)}px, 0)`;
        }
        if (
          Math.abs(sp.tx - sp.x) < 0.04 &&
          Math.abs(sp.ty - sp.y) < 0.04 &&
          Math.abs(sp.vx) < 0.04 &&
          Math.abs(sp.vy) < 0.04 &&
          Math.abs(sp.ts - sp.s) < 0.005
        ) {
          if (sp.tx === 0 && sp.ty === 0) active.delete(el);
        }
      });
      rafId = active.size ? requestAnimationFrame(step) : 0;
    };

    document.addEventListener("pointermove", (e) => {
      const el = e.target.closest(".btn.magnetic, .btn.primary, .vpn-orb");
      if (!el) return;
      const r = el.getBoundingClientRect();
      const dx = (e.clientX - (r.left + r.width / 2)) * 0.22;
      const dy = (e.clientY - (r.top + r.height / 2)) * 0.22;
      const sp = getSpring(el);
      sp.tx = Math.max(-9, Math.min(9, dx));
      sp.ty = Math.max(-7, Math.min(7, dy));
      sp.ts = el.classList.contains("vpn-orb") ? 1.03 : 1.02;
      active.add(el);
      if (!rafId) rafId = requestAnimationFrame(step);
    }, { passive: true });
    document.addEventListener("pointerout", (e) => {
      const el = e.target.closest(".btn.magnetic, .btn.primary, .vpn-orb");
      if (el && !el.contains(e.relatedTarget)) {
        const sp = getSpring(el);
        sp.tx = 0;
        sp.ty = 0;
        sp.ts = 1;
        active.add(el);
        if (!rafId) rafId = requestAnimationFrame(step);
      }
    }, { passive: true });
  }

  function updatePillGlide(container) {
    if (!container) return;
    const active = container.querySelector(":scope > button.active");
    let pill = container.querySelector(":scope > .glide-indicator");
    if (!pill) {
      pill = document.createElement("span");
      pill.className = "glide-indicator";
      pill.setAttribute("aria-hidden", "true");
      container.prepend(pill);
      container.classList.add("has-glide");
    }
    if (!active || active.offsetWidth === 0) {
      pill.classList.remove("ready");
      return;
    }
    pill.style.width = `${active.offsetWidth}px`;
    pill.style.height = `${active.offsetHeight}px`;
    pill.style.transform = `translate3d(${active.offsetLeft}px, ${active.offsetTop}px, 0)`;
    pill.classList.add("ready");
  }

  function initPillGlide() {
    const selectors = ".sub-nav, .seg-tabs, .depth-switcher";
    document.querySelectorAll(selectors).forEach((c) => updatePillGlide(c));
    document.addEventListener("click", (e) => {
      const btn = e.target.closest(".sub-nav > button, .seg-tabs > button, .depth-switcher > button");
      if (!btn) return;
      const box = btn.parentElement;
      requestAnimationFrame(() => updatePillGlide(box));
    });
    window.addEventListener("resize", () => {
      document.querySelectorAll(selectors).forEach((c) => updatePillGlide(c));
    }, { passive: true });
  }

  function renderSkeleton(container, kind = "chip", count = 6) {
    if (!container) return;
    container.innerHTML = "";
    const wrap = document.createElement("div");
    wrap.className = "skeleton-group";
    for (let i = 0; i < count; i++) {
      const s = document.createElement("div");
      s.className = kind === "card" ? "skeleton-card" : "skeleton-chip";
      if (kind === "chip") s.style.width = `${110 + (i % 3) * 38}px`;
      wrap.appendChild(s);
    }
    container.appendChild(wrap);
  }

  function handoffReveal(container) {
    if (!container || reducedMotionMq()) return;
    container.classList.remove("handoff-reveal");
    void container.offsetWidth;
    container.classList.add("handoff-reveal");
  }

  const btnProgress = {
    start(btn) {
      if (!btn) return;
      btn.dataset.origHtml = btn.innerHTML;
      btn.classList.add("btn-progress-active");
      btn.classList.remove("btn-prog-done", "btn-prog-err");
      btn.style.setProperty("--btn-prog", "12");
      let bar = btn.querySelector(".btn-prog-bar");
      if (!bar) {
        bar = document.createElement("span");
        bar.className = "btn-prog-bar";
        btn.prepend(bar);
      }
      let pctEl = btn.querySelector(".btn-prog-pct");
      if (!pctEl) {
        pctEl = document.createElement("span");
        pctEl.className = "btn-prog-pct";
        pctEl.textContent = "12%";
        btn.appendChild(pctEl);
      }
      btn.disabled = true;
    },
    update(btn, pct) {
      if (!btn) return;
      const v = Math.round(Math.max(0, Math.min(100, pct)));
      btn.style.setProperty("--btn-prog", String(v));
      const pctEl = btn.querySelector(".btn-prog-pct");
      if (pctEl) pctEl.textContent = `${v}%`;
    },
    finish(btn, ok = true) {
      if (!btn) return;
      btn.style.setProperty("--btn-prog", "100");
      const pctEl = btn.querySelector(".btn-prog-pct");
      if (pctEl) pctEl.remove();
      btn.classList.add(ok ? "btn-prog-done" : "btn-prog-err");
      if (ok && !btn.querySelector(".btn-prog-check")) {
        const chk = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        chk.setAttribute("viewBox", "0 0 24 24");
        chk.setAttribute("class", "btn-prog-check");
        chk.setAttribute("aria-hidden", "true");
        chk.innerHTML = `<path d="M5 13l4 4L19 7" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`;
        btn.appendChild(chk);
      }
      setTimeout(() => {
        btn.classList.remove("btn-progress-active", "btn-prog-done", "btn-prog-err");
        btn.querySelector(".btn-prog-bar")?.remove();
        btn.querySelector(".btn-prog-pct")?.remove();
        btn.querySelector(".btn-prog-check")?.remove();
        btn.style.removeProperty("--btn-prog");
        btn.disabled = false;
      }, 680);
    },
  };

  function openOriginAware(panelEl, triggerEl) {
    if (!panelEl || reducedMotionMq()) return;
    const tr = triggerEl || lastMotionTrigger || $("cmdPaletteBtn");
    if (tr && typeof tr.getBoundingClientRect === "function") {
      const a = tr.getBoundingClientRect();
      const b = panelEl.getBoundingClientRect();
      const ox = Math.max(0, Math.min(100, ((a.left + a.width / 2 - b.left) / Math.max(1, b.width)) * 100));
      const oy = Math.max(0, Math.min(100, ((a.top + a.height / 2 - b.top) / Math.max(1, b.height)) * 100));
      panelEl.style.transformOrigin = `${ox.toFixed(1)}% ${oy.toFixed(1)}%`;
    }
    panelEl.classList.remove("origin-aware-panel");
    void panelEl.offsetWidth;
    panelEl.classList.add("origin-aware-panel");
  }

  function initSearchExpand() {
    document.querySelectorAll(".search-expand-wrap").forEach((wrap) => {
      const inp = wrap.querySelector("input");
      if (!inp) return;
      const sync = () => wrap.classList.toggle("has-value", !!inp.value.trim());
      inp.addEventListener("input", sync);
      wrap.addEventListener("click", (e) => {
        if (!e.target.closest(".search-clear-btn")) inp.focus();
      });
      sync();
    });
    document.querySelectorAll(".search-clear-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = $(btn.dataset.clearFor);
        if (!target) return;
        target.value = "";
        target.dispatchEvent(new Event("input", { bubbles: true }));
        target.focus();
      });
    });
  }

  function initVelocityTilt() {
    if (reducedMotionMq()) return;
    const selector = ".kpi-card, .goal-card, .forensic-card, .vpn-hero-card, .srv-card";
    const springs = new WeakMap();
    const active = new Set();
    let rafId = 0;
    let lastX = 0, lastY = 0, lastT = performance.now();

    const getS = (el) => {
      let s = springs.get(el);
      if (!s) {
        s = { rx: 0, ry: 0, trx: 0, try_: 0 };
        springs.set(el, s);
      }
      return s;
    };

    const step = () => {
      active.forEach((el) => {
        const s = getS(el);
        s.rx += (s.trx - s.rx) * 0.18;
        s.ry += (s.try_ - s.ry) * 0.18;
        el.style.setProperty("--card-rx", `${s.rx.toFixed(2)}deg`);
        el.style.setProperty("--card-ry", `${s.ry.toFixed(2)}deg`);
        if (Math.abs(s.trx - s.rx) < 0.05 && Math.abs(s.try_ - s.ry) < 0.05 && s.trx === 0 && s.try_ === 0) {
          active.delete(el);
        }
      });
      rafId = active.size ? requestAnimationFrame(step) : 0;
    };

    document.addEventListener("pointermove", (e) => {
      const card = e.target.closest(selector);
      if (!card) return;
      const now = performance.now();
      const dt = Math.max(8, now - lastT);
      const vx = Math.max(-2.5, Math.min(2.5, (e.clientX - lastX) / dt));
      const vy = Math.max(-2.5, Math.min(2.5, (e.clientY - lastY) / dt));
      lastX = e.clientX;
      lastY = e.clientY;
      lastT = now;
      const r = card.getBoundingClientRect();
      const nx = (e.clientX - r.left) / Math.max(1, r.width) - 0.5;
      const ny = (e.clientY - r.top) / Math.max(1, r.height) - 0.5;
      card.classList.add("vel-tilt-active");
      const s = getS(card);
      s.trx = -ny * 7.5 - vy * 2.8;
      s.try_ = nx * 7.5 + vx * 2.8;
      card.style.setProperty("--vel-glare-x", `${((nx + 0.5) * 100).toFixed(1)}%`);
      card.style.setProperty("--vel-glare-y", `${((ny + 0.5) * 100).toFixed(1)}%`);
      card.style.setProperty("--vel-glare-o", "1");
      active.add(card);
      if (!rafId) rafId = requestAnimationFrame(step);
    }, { passive: true });
    document.addEventListener("pointerout", (e) => {
      const card = e.target.closest(selector);
      if (card && !card.contains(e.relatedTarget)) {
        const s = getS(card);
        s.trx = 0;
        s.try_ = 0;
        card.style.setProperty("--vel-glare-o", "0");
        active.add(card);
        if (!rafId) rafId = requestAnimationFrame(step);
      }
    }, { passive: true });
  }

  function initForensicsUi() {
    if ($("forensicsRunBtn")) {
      $("forensicsRunBtn").addEventListener("click", async () => {
        const btn = $("forensicsRunBtn");
        const box = $("forensicsResults");
        btnProgress.start(btn);
        renderSkeleton(box, "card", 3);
        try {
          btnProgress.update(btn, 45);
          const res = await api("/api/network/isp-forensics", { method: "POST", body: "{}" });
          const rep = res.report;
          btnProgress.update(btn, 92);
          if (box && rep) {
            const isFa = state.lang === "fa";
            const cards = (rep.attributions || []).map((c) => {
              const title = isFa ? c.title_fa : c.title_en;
              const sum = isFa ? c.summary_fa : c.summary_en;
              return `<div class="forensic-card ${esc(c.severity)}"><div class="f-head"><span>${esc(title)}</span><span class="badge subtle">${esc(c.severity.toUpperCase())} · ${c.confidence_pct}%</span></div><div class="muted small">${esc(sum)}</div></div>`;
            }).join("");
            const rec = isFa ? rep.recommended_summary_fa : rep.recommended_summary_en;
            box.innerHTML = `<div class="row" style="gap:10px;flex-wrap:wrap"><span class="badge subtle mono">Domestic: ${rep.domestic_avg_ms ?? "—"} ms</span><span class="badge subtle mono">Intl: ${rep.international_avg_ms ?? "—"} ms</span><span class="badge subtle mono">Ratio: ${rep.throttling_ratio ?? "—"}×</span><span class="badge ${rep.dns_poisoned ? "err" : "ok"}">DNS: ${rep.dns_poisoned ? "Hijacked" : "Clean"}</span><span class="badge ${rep.quic_blocked ? "warn" : "ok"}">QUIC: ${rep.quic_blocked ? "Blocked" : "Open"}</span></div><div class="forensic-grid">${cards}</div><div class="forensic-rec"><strong>${isFa ? "استراتژی پیشنهادی" : "Recommended Strategy"} (${esc(rep.recommended_preset)}):</strong> ${esc(rec)}</div><div class="muted small mono" style="margin-top:6px;word-break:break-all">SHA-256: ${esc(rep.sha256_digest)}</div>`;
            handoffReveal(box);
          }
          btnProgress.finish(btn, true);
          toast("ISP Forensics audit complete ✓");
        } catch (e) {
          btnProgress.finish(btn, false);
          if (box) box.textContent = e.message;
          toast(e.message, true);
        }
      });
    }
    if ($("forensicsExportHtmlBtn")) {
      $("forensicsExportHtmlBtn").addEventListener("click", () => {
        const redact = $("forensicsRedactChk") ? $("forensicsRedactChk").checked : true;
        window.open(`/api/network/forensics-report?lang=${encodeURIComponent(state.lang)}&redact=${redact}`, "_blank");
      });
    }
    if ($("bAwgRandomBtn")) {
      $("bAwgRandomBtn").addEventListener("click", () => {
        const rnd = (min, max) => min + Math.floor(Math.random() * (max - min + 1));
        if ($("bAwgJc")) $("bAwgJc").value = rnd(4, 10);
        const jmin = rnd(20, 60);
        if ($("bAwgJmin")) $("bAwgJmin").value = jmin;
        if ($("bAwgJmax")) $("bAwgJmax").value = jmin + rnd(30, 80);
        if ($("bAwgS1")) $("bAwgS1").value = rnd(18, 64);
        if ($("bAwgS2")) $("bAwgS2").value = rnd(24, 96);
        if ($("bAwgH1")) $("bAwgH1").value = rnd(100000, 900000);
        if ($("bAwgH2")) $("bAwgH2").value = rnd(1000000, 1900000);
        if ($("bAwgH3")) $("bAwgH3").value = rnd(2000000, 2900000);
        if ($("bAwgH4")) $("bAwgH4").value = rnd(3000000, 3900000);
        toast("Generated fresh AmneziaWG obfuscation parameters ✓");
      });
    }
  }

  const DEPTH_RANK = { simple: 0, guided: 1, expert: 2 };

  function applyWorkspaceDepth(tabKey, depth) {
    const d = Object.prototype.hasOwnProperty.call(DEPTH_RANK, depth) ? depth : "guided";
    const section = document.getElementById(`tab-${tabKey}`);
    if (!section) return;
    section.dataset.depth = d;
    try { localStorage.setItem(`echelon_depth_${tabKey}`, d); } catch {}
    const seg = section.querySelector(`.depth-switcher[data-depth-tab="${tabKey}"]`);
    if (seg) {
      seg.querySelectorAll("button[data-depth]").forEach((b) => {
        const active = b.dataset.depth === d;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      requestAnimationFrame(() => updatePillGlide(seg));
    }
    const rank = DEPTH_RANK[d];
    section.querySelectorAll("[data-min-depth]").forEach((el) => {
      const req = DEPTH_RANK[el.dataset.minDepth] ?? 0;
      el.classList.toggle("depth-hidden", rank < req);
    });
    section.querySelectorAll("[data-max-depth]").forEach((el) => {
      const max = DEPTH_RANK[el.dataset.maxDepth] ?? 2;
      el.classList.toggle("depth-hidden", rank > max);
    });
    const subNav = section.querySelector(".sub-nav");
    if (subNav) {
      const curActive = subNav.querySelector("button.active[data-subnav]");
      if (curActive && curActive.classList.contains("depth-hidden")) {
        const firstVisible = subNav.querySelector("button[data-subnav]:not(.depth-hidden)");
        if (firstVisible) firstVisible.click();
      }
      requestAnimationFrame(() => updatePillGlide(subNav));
    }
    handoffReveal(section);
  }

  function initDepthSwitchers() {
    document.querySelectorAll(".depth-switcher[data-depth-tab]").forEach((seg) => {
      const tabKey = seg.dataset.depthTab;
      let saved = "guided";
      try {
        const raw = localStorage.getItem(`echelon_depth_${tabKey}`);
        if (raw && Object.prototype.hasOwnProperty.call(DEPTH_RANK, raw)) saved = raw;
      } catch {}
      applyWorkspaceDepth(tabKey, saved);
      seg.addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-depth]");
        if (!btn) return;
        applyWorkspaceDepth(tabKey, btn.dataset.depth);
      });
    });
  }

  function initGoalWizard() {
    const grid = $("wizardGoalGrid");
    const ccBar = $("wizardCountryBar");
    const resBox = $("wizardResultBox");
    const synthBtn = $("wizardSynthesizeBtn");
    const synthConnBtn = $("wizardSynthesizeConnectBtn");
    const resetBtn = $("wizardResetBtn");
    if (!grid) return;

    const getGoals = () => [...grid.querySelectorAll(".goal-card.active")].map((c) => c.dataset.goal);
    const getCc = () => {
      const active = ccBar?.querySelector("button.active");
      return active ? (active.dataset.wizCc || "") : "";
    };

    const loadFavGoals = () => {
      try { return new Set(JSON.parse(localStorage.getItem("echelon_fav_goals") || "[]")); }
      catch { return new Set(); }
    };
    const saveFavGoals = (set) => {
      try { localStorage.setItem("echelon_fav_goals", JSON.stringify([...set])); } catch {}
    };

    const favGoals = loadFavGoals();
    grid.querySelectorAll(".liquid-heart-btn[data-goal-fav]").forEach((hb) => {
      const id = hb.dataset.goalFav;
      const sync = (liked) => {
        hb.classList.toggle("liked", liked);
        hb.setAttribute("aria-pressed", liked ? "true" : "false");
        const ico = hb.querySelector(".lh-icon");
        if (ico) ico.textContent = liked ? "♥" : "♡";
      };
      sync(favGoals.has(id));
      hb.addEventListener("click", (e) => {
        e.stopPropagation();
        const set = loadFavGoals();
        const liked = !set.has(id);
        if (liked) set.add(id); else set.delete(id);
        saveFavGoals(set);
        sync(liked);
        if (liked) {
          hb.classList.remove("pop");
          void hb.offsetWidth;
          hb.classList.add("pop");
          spawnHeartSparks(hb);
        }
      });
    });

    grid.querySelectorAll(".goal-card").forEach((card) => {
      const toggle = () => {
        card.classList.toggle("active");
        if (!getGoals().length) card.classList.add("active");
      };
      card.addEventListener("click", (e) => {
        if (e.target.closest(".liquid-heart-btn")) return;
        toggle();
      });
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      });
    });

    if (ccBar) {
      ccBar.addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-wiz-cc]");
        if (!btn) return;
        ccBar.querySelectorAll("button").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
      });
    }

    const runSynthesis = async (btn, autoConnect) => {
      const payload = {
        goals: getGoals(),
        country: getCc() || "",
        adblock: $("wizAdblockChk") ? $("wizAdblockChk").checked : true,
        direct_domestic: $("wizDirectDomChk") ? $("wizDirectDomChk").checked : true,
        whole_system: $("wizWholeSysChk") ? $("wizWholeSysChk").checked : false,
        stealth_shield: $("wizStealthChk") ? $("wizStealthChk").checked : true,
        target_device: "pc",
      };
      btnProgress.start(btn);
      try {
        btnProgress.update(btn, 40);
        const data = await api("/api/wizard/synthesize", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        btnProgress.update(btn, 88);
        if (resBox) {
          const isFa = state.lang === "fa";
          const sum = isFa ? data.summary_fa : data.summary_en;
          const ccLabel = payload.country || (isFa ? "خودکار" : "Auto");
          resBox.innerHTML = `<div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:6px"><strong>${esc(sum || "Optimal profile synthesized")}</strong><span class="badge ok mono">Score ${esc(String(data.validation_score ?? 100))}/100</span></div><div class="row" style="gap:6px;flex-wrap:wrap;margin-top:6px"><span class="badge subtle mono">${esc(data.recommended_routing_mode || "balanced")}</span><span class="badge subtle mono">Exit: ${esc(ccLabel)}</span><span class="badge subtle mono">Links: ${esc(String(data.server_links_count ?? 0))}</span><span class="badge subtle mono">${esc(data.recommended_tunnel_mode || (payload.whole_system ? "tun" : "system_proxy"))}</span></div>`;
          resBox.hidden = false;
          handoffReveal(resBox);
        }
        btnProgress.finish(btn, true);
        toast(autoConnect ? "Synthesized & triggering connect ✓" : "Optimal setup synthesized ✓");
        if (autoConnect && $("vpnPowerOrb") && $("vpnPowerOrb").dataset.state === "disconnected") {
          $("vpnPowerOrb").click();
        }
      } catch (e) {
        btnProgress.finish(btn, false);
        toast(e.message, true);
      }
    };

    if (synthBtn) synthBtn.addEventListener("click", () => runSynthesis(synthBtn, false));
    if (synthConnBtn) synthConnBtn.addEventListener("click", () => runSynthesis(synthConnBtn, true));

    if (resetBtn) {
      attachHoldToConfirm(resetBtn, () => {
        grid.querySelectorAll(".goal-card").forEach((c, idx) => c.classList.toggle("active", idx === 0));
        if (ccBar) {
          ccBar.querySelectorAll("button").forEach((b, idx) => b.classList.toggle("active", idx === 0));
        }
        if ($("wizAdblockChk")) $("wizAdblockChk").checked = true;
        if ($("wizDirectDomChk")) $("wizDirectDomChk").checked = true;
        if ($("wizWholeSysChk")) $("wizWholeSysChk").checked = false;
        if ($("wizStealthChk")) $("wizStealthChk").checked = true;
        if (resBox) resBox.hidden = true;
        toast("Goal Composer reset ✓");
      }, 750);
    }

    if ($("latQuickHealthBtn")) {
      $("latQuickHealthBtn").addEventListener("click", async () => {
        const btn = $("latQuickHealthBtn");
        const out = $("latQuickHealthStatus");
        btnProgress.start(btn);
        try {
          btnProgress.update(btn, 50);
          const res = await api("/api/network/isp-forensics", { method: "POST", body: "{}" });
          const rep = res.report;
          btnProgress.update(btn, 95);
          if (out && rep) {
            out.innerHTML = `<span class="badge ${rep.dns_poisoned ? "err" : "ok"}">DNS: ${rep.dns_poisoned ? "Hijacked" : "Clean"}</span> <span class="badge ${rep.quic_blocked ? "warn" : "ok"}">QUIC: ${rep.quic_blocked ? "Blocked" : "Open"}</span> <span class="badge subtle mono">Ratio: ${rep.throttling_ratio ?? "—"}×</span>`;
          }
          btnProgress.finish(btn, true);
        } catch (e) {
          btnProgress.finish(btn, false);
          if (out) out.textContent = e.message;
        }
      });
    }
  }

  function initMotionPhysics() {
    document.addEventListener("pointerdown", (e) => {
      const btn = e.target.closest("button, .nav-btn, .chip-btn");
      if (btn) lastMotionTrigger = btn;
    }, { passive: true });
    initToggleSquash();
    initMagneticButtons();
    initPillGlide();
    initSearchExpand();
    initVelocityTilt();
    initForensicsUi();
    initDepthSwitchers();
    initGoalWizard();
  }

  init().catch((e) => {
    setStatus("err", e.message);
  });
})();
