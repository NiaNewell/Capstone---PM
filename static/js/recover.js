(function () {
  const form = document.getElementById("recover-form");
  const message = document.getElementById("message");

  if (!form) return;

  const isUsbFlow = !!document.getElementById("new-pin");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    message.textContent = "";

    let path;
    let payload;

    if (isUsbFlow) {
      const password = document.getElementById("password").value;
      const recovery_key = document.getElementById("recovery-key-input").value;
      const new_pin = document.getElementById("new-pin").value;
      const confirm_pin = document.getElementById("new-pin-confirm").value;

      if (!password || !recovery_key || !new_pin || !confirm_pin) {
        message.textContent = "Fill in all four fields.";
        return;
      }

      if (new_pin !== confirm_pin) {
        message.textContent = "PINs do not match.";
        return;
      }


      path = "/auth/recover/usb";
      payload = { password, recovery_key, new_pin };
    } else {
      const pin = document.getElementById("pin").value;
      const recovery_key = document.getElementById("recovery-key").value;
      const new_password = document.getElementById("new-password").value;
      const confirm_pass = document.getElementById("new-password-confirm").value;

      if (!pin || !recovery_key || !new_password || !confirm_pass) {
        message.textContent = "Fill in all four fields.";
        return;
      }

      if (new_password !== confirm_pass) {
      message.textContent = "Passwords do not match.";
      return;
    }

      path = "/auth/recover/password";
      payload = { pin, recovery_key, new_password };
    }

    const result = await postJSON(path, payload);

    if (result.status === 429) {
      message.textContent = "Too many attempts. Wait a minute and try again.";
      return;
    }


    if (!result.ok) {
      message.textContent = (result.data && result.data.error) || "Recovery failed.";
      return;
    }

    // success: show the new recovery key, save the token, send to vault
    sessionStorage.setItem("token", result.data.token);
    form.classList.add("hidden");

    const panel = document.getElementById("recovery-panel");
    const keyEl = document.getElementById("recovery-key-result");
    keyEl.textContent = result.data.recovery_key;
    panel.classList.remove("hidden");
  });

  const done = document.getElementById("recovery-done");
  if (done) {
    done.addEventListener("click", () => {
      window.location.href = "/vault";
    });
  }
})();
