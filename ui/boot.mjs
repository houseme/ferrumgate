const app = document.getElementById("ferrumgate-ui");
let savedLanguage;
try {
  savedLanguage = localStorage.getItem("ferrumgate-ui-navigation-language");
} catch { /* Storage can be disabled. */ }
const language = ["zh-CN", "en"].includes(savedLanguage)
  ? savedLanguage
  : document.documentElement.lang === "en" ? "en" : "zh-CN";
document.title = language === "en" ? "FerrumGate Management" : "FerrumGate 管理台";
const loading = app?.querySelector('[role="status"]');
if (loading) {
  loading.lang = language;
  loading.textContent = language === "en"
    ? "Loading FerrumGate Management…"
    : "正在加载 FerrumGate 管理台…";
}

try {
  const { default: init } = await import("./assets/fg-ui.js");
  await init();
} catch {
  if (app) {
    app.lang = language;
    app.textContent = language === "en"
      ? "Management interface failed to load. Refresh to try again."
      : "管理台加载失败。请刷新后重试。";
  }
}
