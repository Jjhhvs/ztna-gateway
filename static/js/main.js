/**
 * ZTNA Gateway - Frontend Helpers
 * Collects simulated device posture hints, toggles mobile navigation,
 * validates password strength on registration, and handles UI interactions.
 */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Mobile Sidebar Toggle
  const toggleBtn = document.getElementById("sidebarToggle");
  const sidebar = document.getElementById("ztnaSidebar");
  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
  }

  // 2. Populate simulated device posture hints on Auth forms
  const platformInputs = document.querySelectorAll('input[name="platform_hint"]');
  const screenInputs = document.querySelectorAll('input[name="screen_hint"]');
  const platformVal = navigator.platform || "WebPlatform";
  const screenVal = `${window.screen.width}x${window.screen.height}`;

  platformInputs.forEach((el) => (el.value = platformVal));
  screenInputs.forEach((el) => (el.value = screenVal));

  // 3. Password strength indicator on Register page
  const pwdInput = document.getElementById("regPassword");
  const meterBar = document.getElementById("passwordMeterBar");
  const meterText = document.getElementById("passwordMeterText");
  if (pwdInput && meterBar && meterText) {
    pwdInput.addEventListener("input", () => {
      const val = pwdInput.value;
      let score = 0;
      if (val.length >= 8) score++;
      if (/[A-Z]/.test(val)) score++;
      if (/[a-z]/.test(val)) score++;
      if (/[0-9]/.test(val)) score++;
      if (/[^A-Za-z0-9]/.test(val)) score++;

      const widths = ["0%", "25%", "50%", "75%", "90%", "100%"];
      const colors = ["#64748b", "#ef4444", "#f59e0b", "#38bdf8", "#00f2fe", "#10b981"];
      const labels = ["Empty", "Weak", "Fair", "Moderate", "Strong", "Very Strong"];

      meterBar.style.width = widths[score];
      meterBar.style.background = colors[score];
      meterText.textContent = `Password Strength: ${labels[score]}`;
      meterText.style.color = colors[score];
    });
  }

  // 4. Client-side quick search filter for tables
  const searchInput = document.getElementById("tableQuickSearch");
  const filterTable = document.querySelector("[data-filterable='true']");
  if (searchInput && filterTable) {
    searchInput.addEventListener("input", () => {
      const term = searchInput.value.toLowerCase();
      const rows = filterTable.querySelectorAll("tbody tr");
      rows.forEach((row) => {
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(term) ? "" : "none";
      });
    });
  }
});
