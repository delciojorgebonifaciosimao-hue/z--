
import { onRequestGet as getAccount } from "./functions/api/auth/me.js";
import { onRequestPost as login } from "./functions/api/auth/login.js";
import { onRequestPost as logout } from "./functions/api/auth/logout.js";
import { onRequestPost as register } from "./functions/api/auth/register.js";

const routes = new Map([
    ["GET /api/auth/me", getAccount],
    ["POST /api/auth/login", login],
    ["POST /api/auth/logout", logout],
    ["POST /api/auth/register", register]
]);

function allowedOrigins(env) {
    return (env.MOBILE_ORIGINS || "")
        .split(",")
        .map(origin => origin.trim())
        .filter(Boolean);
}

function corsHeaders(origin) {
    return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Max-Age": "600",
        "Vary": "Origin"
    };
}

function withCors(response, origin) {
    const headers = new Headers(response.headers);

    for (const [name, value] of Object.entries(corsHeaders(origin))) {
        headers.set(name, value);
    }

    return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers
    });
}

function jsonResponse(data, status = 200) {
    return Response.json(data, {
        status,
        headers: {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"
        }
    });
}

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const origin = request.headers.get("Origin");

        const sameOrigin = origin === url.origin;

        const isAllowedOrigin =
            Boolean(origin) &&
            (sameOrigin || allowedOrigins(env).includes(origin));

        // CORS preflight
        if (request.method === "OPTIONS") {
            if (!isAllowedOrigin) {
                return jsonResponse({
                    ok: false,
                    error: "Origem não autorizada."
                }, 403);
            }

            return new Response(null, {
                status: 204,
                headers: corsHeaders(origin)
            });
        }

        // Validar origem quando fornecida
        if (origin && !isAllowedOrigin) {
            return jsonResponse({
                ok: false,
                error: "Origem não autorizada."
            }, 403);
        }

        // API: verificar estado
        if (url.pathname === "/health" && request.method === "GET") {
            const response = jsonResponse({
                ok: true,
                service: "za-market-api",
                status: "online"
            });

            return origin && isAllowedOrigin
                ? withCors(response, origin)
                : response;
        }

        // API: procurar endpoint
        const handler = routes.get(
            `${request.method} ${url.pathname}`
        );

        if (handler) {
            try {
                const response = await handler({
                    request,
                    env
                });

                return origin && isAllowedOrigin
                    ? withCors(response, origin)
                    : response;

            } catch (error) {
                console.error("Erro na API Z-á:", error);

                const response = jsonResponse({
                    ok: false,
                    error: "Erro interno do servidor."
                }, 500);

                return origin && isAllowedOrigin
                    ? withCors(response, origin)
                    : response;
            }
        }

        // Endpoints de API desconhecidos não devem servir HTML
        if (url.pathname.startsWith("/api/")) {
            return jsonResponse({
                ok: false,
                error: "Endpoint não encontrado."
            }, 404);
        }

        // Servir o frontend do Z-á
        if (env.ASSETS) {
            return env.ASSETS.fetch(request);
        }

        return jsonResponse({
            ok: false,
            error: "Os ficheiros do frontend não estão configurados."
        }, 503);
    }
};
