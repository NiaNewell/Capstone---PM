(function () {
  const loginForm = document.getElementById("login-form");
  const message = document.getElementById("message");

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    message.textContent = "";

    const pin = document.getElementById("pin").value;
    const password = document.getElementById("password").value;

    if (!pin || !password) {
      message.textContent = "Enter your PIN and master password.";
      return;
    }

    const result = await postJSON("/auth/login", { pin, password });

    if (result.ok && result.data && result.data.token) {
      sessionStorage.setItem("token", result.data.token);
      window.location.href = "/vault";
      return;
    }

    if (result.status === 429) {
      message.textContent = "Too many attempts. Wait a minute and try again.";
    } else {
      message.textContent =
        (result.data && result.data.error) || "Authentication failed.";
    }
  });
})();
