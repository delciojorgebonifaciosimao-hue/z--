
import {
    getSessionUser,
    json
} from "../../_shared/auth.js";

export async function onRequestGet({ request, env }) {
    if (!env.DB) {
        return json({
            error: "A base de dados ainda não está configurada."
        }, 503);
    }

    const user = await getSessionUser(request, env);

    if (!user) {
        return json({
            error: "Sessão não encontrada."
        }, 401);
    }

    return json({
        user
    });
}
