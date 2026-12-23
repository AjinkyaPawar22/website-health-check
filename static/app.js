const form = document.querySelector("#check-form");
const button = document.querySelector("#check-button");
const score = document.querySelector("[data-score]");

if (form && button) {
  form.addEventListener("submit", () => {
    button.disabled = true;
    button.textContent = button.dataset.checking;
  });
}

if (score) {
  const target = Number(score.dataset.score);
  if (Number.isFinite(target) && target > 0) {
    const started = performance.now();
    const duration = 700;
    const tick = (now) => {
      const progress = Math.min((now - started) / duration, 1);
      score.textContent = Math.round(target * progress);
      if (progress < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
}
