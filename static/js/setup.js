(function () {
const form = document.getElementById("setup-form");
const message = document.getElementById("message");

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  message.textContent = "";

  const password = document.getElementById("password").value;
  const confirm = document.getElementById("confirm").value;
  const pin = document.getElementById("pin").value;

  const result = await postJSON("/setup", { password, confirm, pin });

  if (!result.ok) {
    message.textContent =
      (result.data && result.data.error) || "Setup failed.";
    return;
  }

  // shows key once, then redirects to login
  form.classList.add("hidden");
  document.getElementById("recovery-key").textContent = result.data.recovery_key;
  document.getElementById("recovery-panel").classList.remove("hidden");
});

document.getElementById("recovery-done").addEventListener("click", () => {
  window.location.href = "/";
})
}) ();
