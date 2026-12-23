
import {
    createSession,
    isValidPassword,
    json,
    readJson,
    requireSameOrigin,
    verifyAgainstDummy,
    verifyPassword
} from "../../_shared/auth.js";

export async function onRequestPost({ request, env }) {
    const originError = requireSameOrigin(request, env);
    if (originError) return originError;

    if (!env.DB) {
        return json({
            error: "A base de dados ainda não está configurada."
        }, 503);
    }

    const parsed = await readJson(request);
    if (parsed.error) return parsed.error;

    const email = typeof parsed.value.email === "string"
        ? parsed.value.email.trim().toLowerCase()
        : "";

    const password = parsed.value.password;

    if (!email || email.length > 254 || !isValidPassword(password)) {
        return json({
            error: "E-mail ou palavra-passe incorretos."
        }, 401);
    }

    const user = await env.DB.prepare(
        `SELECT
            id,
            name,
            email,
            password_salt,
            password_hash
         FROM users
         WHERE email = ?`
    )
    .bind(email)
    .first();

    if (!user) {
        await verifyAgainstDummy(password);

        return json({
            error: "E-mail ou palavra-passe incorretos."
        }, 401);
    }

    const valid = await verifyPassword(
        password,
        user.password_salt,
        user.password_hash
    );

    if (!valid) {
        return json({
            error: "E-mail ou palavra-passe incorretos."
        }, 401);
    }

    return createSession(request, env, user);
}
