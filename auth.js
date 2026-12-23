
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7;
const PASSWORD_ITERATIONS = 600000;
const MAX_BODY_BYTES = 16 * 1024;

const DUMMY_SALT = "MDEyMzQ1Njc4OWFiY2RlZg";
const DUMMY_HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

// Respostas JSON com protecção contra cache e MIME sniffing
export function json(data, status = 200, headers = {}) {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            ...headers
        }
    });
}

// Validar origem dos pedidos
export function requireSameOrigin(request, env) {
    const origin = request.headers.get("Origin");
    const requestOrigin = new URL(request.url).origin;

    const mobileOrigins = (env.MOBILE_ORIGINS || "")
        .split(",")
        .map(item => item.trim())
        .filter(Boolean);

    if (
        !origin ||
        (origin !== requestOrigin && !mobileOrigins.includes(origin))
    ) {
        return json({
            error: "Pedido de origem inválida."
        }, 403);
    }

    return null;
}

// Ler JSON com limite de tamanho
export async function readJson(request) {
    const contentType = request.headers.get("Content-Type") || "";

    if (!contentType.toLowerCase().startsWith("application/json")) {
        return {
            error: json({
                error: "O pedido tem de usar JSON."
            }, 415)
        };
    }

    const contentLength = Number(
        request.headers.get("Content-Length")
    );

    if (
        Number.isFinite(contentLength) &&
        contentLength > MAX_BODY_BYTES
    ) {
        return {
            error: json({
                error: "O pedido é demasiado grande."
            }, 413)
        };
    }

    const body = await request.text();

    if (new TextEncoder().encode(body).byteLength > MAX_BODY_BYTES) {
        return {
            error: json({
                error: "O pedido é demasiado grande."
            }, 413)
        };
    }

    try {
        const value = JSON.parse(body);

        if (
            !value ||
            typeof value !== "object" ||
            Array.isArray(value)
        ) {
            return {
                error: json({
                    error: "Dados inválidos."
                }, 400)
            };
        }

        return { value };

    } catch (error) {
        if (error instanceof SyntaxError) {
            return {
                error: json({
                    error: "JSON inválido."
                }, 400)
            };
        }

        throw error;
    }
}

// Codificação Base64 URL-safe
export function encodeBase64Url(bytes) {
    let binary = "";

    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
}

function decodeBase64Url(value) {
    const base64 = value
        .replace(/-/g, "+")
        .replace(/_/g, "/");

    const binary = atob(
        base64 + "=".repeat((4 - base64.length % 4) % 4)
    );

    return Uint8Array.from(
        binary,
        character => character.charCodeAt(0)
    );
}

// Hash seguro de palavras-passe com PBKDF2
export async function hashPassword(password, saltValue) {
    const salt = saltValue
        ? decodeBase64Url(saltValue)
        : crypto.getRandomValues(new Uint8Array(16));

    const material = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits({
        name: "PBKDF2",
        hash: "SHA-256",
        salt,
        iterations: PASSWORD_ITERATIONS
    }, material, 256);

    return {
        salt: saltValue || encodeBase64Url(salt),
        hash: encodeBase64Url(new Uint8Array(bits))
    };
}

// Comparação em tempo constante
function constantTimeEqual(left, right) {
    const leftBytes = new TextEncoder().encode(left);
    const rightBytes = new TextEncoder().encode(right);

    let difference = leftBytes.length ^ rightBytes.length;

    const length = Math.max(
        leftBytes.length,
        rightBytes.length
    );

    for (let index = 0; index < length; index++) {
        difference |=
            (leftBytes[index] || 0) ^
            (rightBytes[index] || 0);
    }

    return difference === 0;
}

// Verificar palavra-passe
export async function verifyPassword(password, salt, expectedHash) {
    const actual = await hashPassword(password, salt);

    return constantTimeEqual(
        actual.hash,
        expectedHash
    );
}

// SHA-256 para proteger tokens de sessão na base de dados
async function sha256(value) {
    const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(value)
    );

    return encodeBase64Url(new Uint8Array(digest));
}

// Nome seguro do cookie
function sessionCookieName(request) {
    return new URL(request.url).protocol === "https:"
        ? "__Host-za_session"
        : "za_session";
}

// Construir cookie de sessão
function sessionCookie(request, token, maxAge, crossOrigin = false) {
    const secure = new URL(request.url).protocol === "https:";

    const name = sessionCookieName(request);
    const sameSite = crossOrigin ? "None" : "Lax";

    return [
        `${name}=${token}`,
        "Path=/",
        "HttpOnly",
        `SameSite=${sameSite}`,
        `Max-Age=${maxAge}`,
        ...(secure ? ["Secure"] : [])
    ].join("; ");
}

// Ler cookie
function readCookie(request, name) {
    const cookies = request.headers.get("Cookie") || "";

    for (const cookie of cookies.split(";")) {
        const separator = cookie.indexOf("=");

        if (separator < 0) continue;

        if (cookie.slice(0, separator).trim() === name) {
            return cookie.slice(separator + 1).trim();
        }
    }

    return null;
}

// Obter token actual
function currentSessionToken(request) {
    return readCookie(
        request,
        sessionCookieName(request)
    );
}

// Criar sessão segura
export async function createSession(request, env, user) {
    const origin = request.headers.get("Origin");
    const crossOrigin = origin !== new URL(request.url).origin;

    // Revogar sessão anterior do mesmo navegador
    const previousToken = currentSessionToken(request);

    if (previousToken) {
        const previousHash = await sha256(previousToken);

        await env.DB.prepare(
            "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(previousHash).run();
    }

    // Gerar token aleatório de 256 bits
    const token = encodeBase64Url(
        crypto.getRandomValues(new Uint8Array(32))
    );

    // Guardar apenas o hash do token
    const tokenHash = await sha256(token);

    const expiresAt =
        Date.now() + SESSION_TTL_SECONDS * 1000;

    // Limpar sessões expiradas
    await env.DB.prepare(
        "DELETE FROM sessions WHERE expires_at <= ?"
    ).bind(Date.now()).run();

    // Guardar nova sessão
    await env.DB.prepare(
        `INSERT INTO sessions (
            token_hash,
            user_id,
            expires_at
        ) VALUES (?, ?, ?)`
    ).bind(
        tokenHash,
        user.id,
        expiresAt
    ).run();

    return json({
        user: {
            id: user.id,
            name: user.name,
            email: user.email
        }
    }, 200, {
        "Set-Cookie": sessionCookie(
            request,
            token,
            SESSION_TTL_SECONDS,
            crossOrigin
        )
    });
}

// Consultar utilizador autenticado
export async function getSessionUser(request, env) {
    const token = currentSessionToken(request);

    if (!token) return null;

    const tokenHash = await sha256(token);

    // CORRECÇÃO: JOIN entre sessions e users
    const result = await env.DB.prepare(
        `SELECT
            users.id,
            users.name,
            users.email
         FROM sessions
         INNER JOIN users
            ON users.id = sessions.user_id
         WHERE sessions.token_hash = ?
           AND sessions.expires_at > ?
         LIMIT 1`
    ).bind(
        tokenHash,
        Date.now()
    ).first();

    return result || null;
}

// Terminar sessão e invalidar token
export async function deleteSession(request, env) {
    const origin = request.headers.get("Origin");
    const crossOrigin = origin !== new URL(request.url).origin;

    const token = currentSessionToken(request);

    if (token) {
        const tokenHash = await sha256(token);

        await env.DB.prepare(
            "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(tokenHash).run();
    }

    return json({
        ok: true,
        message: "Sessão terminada com sucesso."
    }, 200, {
        "Set-Cookie": sessionCookie(
            request,
            "",
            0,
            crossOrigin
        )
    });
}

// Validar palavra-passe
export function isValidPassword(password) {
    return typeof password === "string"
        && Array.from(password).length >= 10
        && new TextEncoder().encode(password).byteLength <= 128;
}

// Verificação fictícia para reduzir diferenças de tempo
// quando o utilizador não existe
export async function verifyAgainstDummy(password) {
    const dummy = await hashPassword(
        password,
        DUMMY_SALT
    );

    return constantTimeEqual(
        dummy.hash,
        DUMMY_HASH
    );
}
