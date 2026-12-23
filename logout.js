import { deleteSession, json, requireSameOrigin } from "../../_shared/auth.js";

export async function onRequestPost({ request, env }) {
    const originError = requireSameOrigin(request, env);
    if (originError) return originError;
    if (!env.DB) return json({ error: "A base de dados ainda não está configurada." }, 503);
    return deleteSession(request, env);
}
