const copyButtons = document.querySelectorAll("[data-copy]");
const chinese = document.documentElement.lang.toLowerCase().startsWith("zh");

for (const button of copyButtons) {
  const original = button.textContent;
  let restoreTimer;
  button.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    const value = button.getAttribute("data-copy") || "";
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = chinese ? "已复制" : "Copied";
    } catch {
      button.textContent = chinese ? "复制失败" : "Copy failed";
    }
    window.clearTimeout(restoreTimer);
    restoreTimer = window.setTimeout(() => {
      button.textContent = original;
    }, 1400);
  });
}
