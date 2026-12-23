const signupForm = document.querySelector("#signup-form");
const loginForm = document.querySelector("#login-form");
const accountFormTitle = document.querySelector("#account-form-title");
const accountStatus = document.querySelector("#form-status");
const signedInPanel = document.querySelector("#signed-in-panel");
const apiBaseUrl = (window.ZA_API_BASE_URL || "").replace(/\/+$/, "");
const themeToggle = document.querySelector("#theme-toggle");

function showScreen(screenName) {
    document.querySelectorAll("[data-app-screen]").forEach((screen) => {
        screen.hidden = screen.dataset.appScreen !== screenName;
    });
    document.querySelectorAll(".bottom-nav-item").forEach((button) => {
        const isCurrent = button.dataset.goScreen === screenName;
        button.classList.toggle("active", isCurrent);
        if (isCurrent) {
            button.setAttribute("aria-current", "page");
        } else {
            button.removeAttribute("aria-current");
        }
    });
    window.scrollTo(0, 0);
}

document.querySelectorAll("[data-go-screen]").forEach((button) => {
    button.addEventListener("click", (event) => {
        event.preventDefault();
        showScreen(button.dataset.goScreen);
    });
});

function setTheme(isDark) {
    document.body.classList.toggle("theme-dark", isDark);
    themeToggle.textContent = isDark ? "☀" : "☾";
    themeToggle.setAttribute("aria-label", isDark ? "Ativar modo claro" : "Ativar modo escuro");
}

setTheme(localStorage.getItem("za-theme") === "dark");
themeToggle.addEventListener("click", () => {
    const isDark = !document.body.classList.contains("theme-dark");
    setTheme(isDark);
    localStorage.setItem("za-theme", isDark ? "dark" : "light");
});

function showStatus(message, isError) {
    accountStatus.textContent = message;
    accountStatus.classList.toggle("error", Boolean(isError));
}

function showForm(formName) {
    signupForm.hidden = formName !== "signup";
    loginForm.hidden = formName !== "login";
    signedInPanel.hidden = true;
    accountFormTitle.textContent = formName === "signup" ? "Criar conta" : "Iniciar sessão";
    showStatus("", false);
}

function showAccount(user) {
    signupForm.hidden = true;
    loginForm.hidden = true;
    signedInPanel.hidden = false;
    accountFormTitle.textContent = "A sua conta";
    document.querySelector("#account-name").textContent = user.name;
    document.querySelector("#account-email").textContent = user.email;
    showStatus("Sessão iniciada com segurança.", false);
}

async function requestJson(path, options) {
    if (location.protocol === "file:") {
        throw new Error("Abra a aplicação através do APK para usar a sua conta.");
    }
    if (!apiBaseUrl && (location.protocol === "capacitor:" || location.hostname === "localhost")) {
        throw new Error("O servidor da conta ainda não está configurado para esta aplicação.");
    }

    let response;
    try {
        response = await fetch(`${apiBaseUrl}${path}`, {
            credentials: "include",
            ...options
        });
    } catch {
        throw new Error("Não foi possível contactar o servidor da conta. Verifique a ligação à internet.");
    }

    let result;
    try {
        result = await response.json();
    } catch {
        throw new Error("O servidor devolveu uma resposta inválida.");
    }

    if (!response.ok) {
        throw new Error(result.error || "Não foi possível concluir o pedido.");
    }
    return result;
}

function formData(form) {
    return Object.fromEntries(new FormData(form).entries());
}

document.querySelectorAll("[data-show-form]").forEach((button) => {
    button.addEventListener("click", () => showForm(button.dataset.showForm));
});

signupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitButton = signupForm.querySelector('[type="submit"]');
    submitButton.disabled = true;
    showStatus("A criar a sua conta…", false);

    try {
        const result = await requestJson("/api/auth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(formData(signupForm))
        });
        signupForm.reset();
        showAccount(result.user);
        showStatus("A sua conta foi criada.", false);
    } catch (error) {
        showStatus(error.message, true);
    } finally {
        submitButton.disabled = false;
    }
});

loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitButton = loginForm.querySelector('[type="submit"]');
    submitButton.disabled = true;
    showStatus("A iniciar sessão…", false);

    try {
        const result = await requestJson("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(formData(loginForm))
        });
        loginForm.reset();
        showAccount(result.user);
    } catch (error) {
        showStatus(error.message, true);
    } finally {
        submitButton.disabled = false;
    }
});

document.querySelector("#logout-button").addEventListener("click", async () => {
    const button = document.querySelector("#logout-button");
    button.disabled = true;
    try {
        await requestJson("/api/auth/logout", { method: "POST" });
        showForm("signup");
        showStatus("Terminou a sessão.", false);
    } catch (error) {
        showStatus(error.message, true);
    } finally {
        button.disabled = false;
    }
});

async function loadAccount() {
    try {
        const result = await requestJson("/api/auth/me");
        showAccount(result.user);
    } catch (error) {
        if (error.message !== "Sessão não encontrada.") {
            showStatus(error.message, true);
        }
    }
}

loadAccount();
