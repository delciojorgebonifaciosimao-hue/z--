
import {
    createSession,
    hashPassword,
    isValidPassword,
    json,
    readJson,
    requireSameOrigin
} from "../../_shared/auth.js";

export async function onRequestPost({ request, env }) {
    // Validar origem do pedido
    const originError = requireSameOrigin(request, env);
    if (originError) return originError;

    // Verificar base de dados
    if (!env.DB) {
        return json({
            error: "A base de dados ainda não está configurada."
        }, 503);
    }

    // Ler dados enviados
    const parsed = await readJson(request);
    if (parsed.error) return parsed.error;

    const data = parsed.value && typeof parsed.value === "object"
        ? parsed.value
        : {};

    // Extrair dados
    const name = typeof data.name === "string"
        ? data.name.trim()
        : "";

    const email = typeof data.email === "string"
        ? data.email.trim().toLowerCase()
        : "";

    const password = data.password;

    // Validar nome
    if (name.length < 2 || name.length > 100) {
        return json({
            error: "Indique um nome entre 2 e 100 caracteres."
        }, 400);
    }

    // Validar e-mail
    if (
        email.length > 254 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ) {
        return json({
            error: "Indique um endereço de e-mail válido."
        }, 400);
    }

    // Validar palavra-passe
    if (!isValidPassword(password)) {
        return json({
            error: "A palavra-passe deve ter entre 10 e 128 bytes."
        }, 400);
    }

    // Gerar hash seguro da palavra-passe
    const { salt, hash } = await hashPassword(password);

    const id = crypto.randomUUID();
    const now = Date.now();

    // Criar utilizador na base de dados
    const inserted = await env.DB.prepare(
        `INSERT INTO users (
            id,
            name,
            email,
            password_salt,
            password_hash,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(email) DO NOTHING`
    )
    .bind(
        id,
        name,
        email,
        salt,
        hash,
        now
    )
    .run();

    // Verificar se a conta foi criada
    if (!inserted.meta || !inserted.meta.changes) {
        return json({
            error: "Já existe uma conta com este e-mail."
        }, 409);
    }

    // Criar sessão automaticamente
    return createSession(request, env, {
        id,
        name,
        email
    });
}
