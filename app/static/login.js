(() => {
  const passwordInput = document.getElementById("password");
  const toggleBtn = document.getElementById("togglePasswordBtn");
  const eyeOpen = document.getElementById("eyeOpenIcon");
  const eyeClosed = document.getElementById("eyeClosedIcon");

  if (!passwordInput || !toggleBtn || !eyeOpen || !eyeClosed) return;

  toggleBtn.addEventListener("click", () => {
    const isHidden = passwordInput.type === "password";
    passwordInput.type = isHidden ? "text" : "password";
    toggleBtn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
    eyeOpen.classList.toggle("hidden", !isHidden);
    eyeClosed.classList.toggle("hidden", isHidden);
  });
})();
