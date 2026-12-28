// PeelSight monitoring API integration.
// Provisional U03 contract. Injected transport; authenticated production transport supplied by dashboard.

export const ENDPOINTS = Object.freeze({
    interfaces: "/api/monitoring/interfaces",
    sessions: "/api/monitoring/sessions",
    status: "/api/monitoring/status",
    stop: sessionId =>
        `/api/monitoring/sessions/${encodeURIComponent(sessionId)}/stop`
});

export function normalizeCount(value) {
    return Number.isSafeInteger(value) && value >= 0
        ? value
        : null;
}

export function displayCount(value) {
    return normalizeCount(value) ?? "Unavailable";
}

export function parseInterfaces(body) {
    if (
        body?.schema_version !== "interfaces-v1" ||
        !Array.isArray(body.interfaces)
    ) {
        throw new Error("Invalid interface response.");
    }

    return {
        interfaces: body.interfaces.filter(item =>
            typeof item?.id === "string" &&
            item.id.length > 0 &&
            typeof item.label === "string"
        ),
        unavailableReason: body.unavailable_reason ?? null
    };
}

export function parseStatus(body) {
    if (body?.schema_version !== "monitoring-status-v1") {
        throw new Error("Unsupported monitoring response.");
    }

    const session = body.session ?? null;
    const windows = Array.isArray(session?.recent_windows)
        ? session.recent_windows
        : [];

    const latest = windows.reduce((selected, item) =>
        !selected || item.index > selected.index
            ? item
            : selected, null);

    return {
        capability: body.capability ?? "unavailable",

        canStart:
            body.capability === "available" &&
            body.can_start === true,

        canStop:
            body.capability === "available" &&
            session?.can_stop === true &&
            typeof session?.session_id === "string" &&
            session.session_id.length > 0,

        sessionId: session?.session_id ?? null,
        interfaceId: session?.interface_id ?? null,
        latestCompletedRunId: typeof session?.latest_completed_run_id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(session.latest_completed_run_id) ? session.latest_completed_run_id : null,

        captureState:
            session?.state ??
            (body.capability === "available"
                ? "idle"
                : "unavailable"),

        analysisState:
            windows.some(w => w.analysis_status === "running")
                ? "running"
                : windows.some(w => w.analysis_status === "queued")
                    ? "queued"
                    : latest?.analysis_status ?? "unavailable",

        currentWindow: session?.current_window ?? null,
        latestWindow: latest,

        completedWindows:
            normalizeCount(session?.completed_window_count),

        elapsedSeconds:
            normalizeCount(session?.elapsed_seconds),

        queueDepth:
            normalizeCount(session?.queue_depth),

        queueCapacity:
            normalizeCount(session?.queue_capacity),

        collectionGap: session?.last_gap ?? null,

        unavailableReason:
            body.unavailable_reason ?? null,

        stateReason: session?.state_reason ?? null,

        error: session?.error ?? null
    };
}
export function createMonitoringClient(transport, { getAuth } = {}) {
    if (typeof transport !== "function") {
        throw new Error("An injected transport is required.");
    }

    async function request(path, method = "GET", body) {
        const auth = getAuth?.();
        if (getAuth && method !== "GET" && (typeof auth?.token!=="string" || !auth.token.trim() || !["analyst","admin"].includes(auth.role))) {
            throw Object.assign(new Error("Authorized session required."), {status:403});
        }
        const headers = method === "GET" ? {} : {
            "Content-Type":"application/json",
            ...(auth?.token ? {"X-PeelSight-Token":auth.token} : {})
        };
        const response = await transport({path, method, body, headers});

        if (!response || !Number.isInteger(response.status)) {
            throw new Error("Invalid mock API response.");
        }

        if (response.status < 200 || response.status >= 300) {
            const error = new Error(
                typeof response.body?.error === "string" ? response.body.error : response.body?.error?.message || response.body?.message || "Monitoring request failed."
            );

            error.status = response.status;
            error.details = response.body;
            error.retryAfter = response.headers?.get?.("Retry-After") ?? response.headers?.["retry-after"] ?? response.headers?.["Retry-After"] ?? null;
            throw error;
        }

        return response.body;
    }

    return Object.freeze({
        async getInterfaces() {
            return parseInterfaces(
                await request(ENDPOINTS.interfaces)
            );
        },

        async getStatus() {
            return parseStatus(
                await request(ENDPOINTS.status)
            );
        },

        async start(interfaceId, requestId) {
            if (
                typeof interfaceId !== "string" ||
                !interfaceId.trim() ||
                typeof requestId !== "string" ||
                !requestId.trim()
            ) {
                throw new Error(
                    "Interface ID and request ID are required."
                );
            }

            return parseStatus(
                await request(ENDPOINTS.sessions, "POST", {
                    interface_id: interfaceId,
                    request_id: requestId
                })
            );
        },

        async stop(sessionId) {
            if (
                typeof sessionId !== "string" ||
                !sessionId.trim()
            ) {
                throw new Error("Session ID is required.");
            }

            return parseStatus(
                await request(
                    ENDPOINTS.stop(sessionId),
                    "POST",
                    {}
                )
            );
        }
    });
}