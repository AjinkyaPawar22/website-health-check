const form = document.querySelector("#check-form");
const button = document.querySelector("#check-button");
const input = document.querySelector("#url");
const score = document.querySelector("[data-score]");
const result = document.querySelector("#result");

document.querySelectorAll("[data-example]").forEach((chip) => {
  chip.addEventListener("click", () => {
    if (!input) return;
    input.value = chip.dataset.example;
    input.focus();
  });
});

if (form && button) {
  form.addEventListener("submit", () => {
    if (input) input.value = input.value.trim();
    form.setAttribute("aria-busy", "true");
    button.disabled = true;
    button.classList.add("is-checking");
    button.textContent = button.dataset.checking;
    const overlay = document.querySelector("#scan-overlay");
    const stepEl = document.querySelector("#scan-step");
    const bar = document.querySelector("#scan-bar");
    const steps = (form.dataset.scanSteps || "").split("|").filter(Boolean);
    if (overlay && stepEl && bar && steps.length) {
      overlay.hidden = false;
      let index = 0;
      const showStep = () => {
        stepEl.textContent = steps[Math.min(index, steps.length - 1)];
        bar.style.width = `${Math.min(96, ((index + 1) / steps.length) * 100)}%`;
        index += 1;
      };
      showStep();
      window.setInterval(showStep, 650);
    }
  });
}

if (score) {
  const target = Number(score.dataset.score);
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (Number.isFinite(target) && target > 0 && !reduceMotion) {
    const started = performance.now();
    const duration = 800;
    const tick = (now) => {
      const progress = Math.min((now - started) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      score.textContent = Math.round(target * eased);
      if (progress < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
}

if (result) {
  window.setTimeout(() => {
    result.scrollIntoView({ behavior: "smooth", block: "start" });
  }, 250);
}

const copyButton = document.querySelector("[data-copy-result]");
if (copyButton) {
  copyButton.addEventListener("click", async () => {
    const original = copyButton.textContent;
    try {
      await navigator.clipboard.writeText(window.location.href);
      copyButton.textContent = copyButton.dataset.copied;
    } catch {
      copyButton.textContent = window.location.href;
    }
    window.setTimeout(() => { copyButton.textContent = original; }, 1800);
  });
}

const printButton = document.querySelector("[data-print-result]");
if (printButton) printButton.addEventListener("click", () => window.print());

// Tiny celebration for Grade A scores. No library needed.
if (score && Number(score.dataset.score) >= 90 &&
    !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
  const canvas = document.createElement("canvas");
  canvas.className = "confetti";
  document.body.appendChild(canvas);
  const ctx = canvas.getContext("2d");
  canvas.width = window.innerWidth;
  canvas.height = window.innerHeight;
  const colours = ["#4ade80", "#fafafa", "#60a5fa", "#facc15"];
  const pieces = Array.from({ length: 90 }, () => ({
    x: Math.random() * canvas.width,
    y: -20 - Math.random() * canvas.height * 0.35,
    size: 5 + Math.random() * 7,
    speed: 2 + Math.random() * 4,
    drift: -1.5 + Math.random() * 3,
    colour: colours[Math.floor(Math.random() * colours.length)],
  }));
  const started = performance.now();
  const draw = (now) => {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    pieces.forEach((piece) => {
      piece.y += piece.speed;
      piece.x += piece.drift;
      ctx.fillStyle = piece.colour;
      ctx.fillRect(piece.x, piece.y, piece.size, piece.size * 0.62);
    });
    if (now - started < 2600) requestAnimationFrame(draw);
    else canvas.remove();
  };
  requestAnimationFrame(draw);
}
