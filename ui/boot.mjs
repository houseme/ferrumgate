try {
  const { default: init } = await import("./assets/fg-ui.js");
  await init();
} catch {
  const app = document.getElementById("ferrumgate-ui");
  if (app) app.textContent = "管理台加载失败。请刷新后重试。";
}
