import { ENDPOINTS } from "./monitoring-api.mjs";

export function createMonitoringMock() {
    let session = null;
    let failNext = false;
    let sequence = 0;

    const requests = [];
    const acceptedStarts = new Map();

    const interfaces = [
        { id: "mock-eth0", label: "Synthetic Ethernet" },
        { id: "mock-wifi0", label: "Synthetic Wi-Fi" }
    ];

    function status() {
        return {
            schema_version: "monitoring-status-v1",
            capability: "available",
            can_start: !session || session.state === "stopped",
            unavailable_reason: null,
            session: structuredClone(session)
        };
    }

    function respond(body, status = 200) {
        return { status, body };
    }

    async function transport({ path, method, body }) {
        requests.push(structuredClone({ path, method, body }));

        if (failNext) {
            failNext = false;
            return respond({ error: "Synthetic failure" }, 503);
        }

        if (method === "GET" && path === ENDPOINTS.interfaces) {
            return respond({
                schema_version: "interfaces-v1",
                interfaces: structuredClone(interfaces)
            });
        }

        if (method === "GET" && path === ENDPOINTS.status) {
            return respond(status());
        }

        if (method === "POST" && path === ENDPOINTS.sessions) {
            const previous = acceptedStarts.get(body?.request_id);

            if (previous) {
                if (previous.interfaceId !== body.interface_id) {
                    return respond({ error: "Request conflict" }, 409);
                }

                return respond(structuredClone(previous.response));
            }

            if (
                !body?.request_id ||
                !interfaces.some(i => i.id === body.interface_id)
            ) {
                return respond({ error: "Invalid request" }, 400);
            }

            if (session && session.state !== "stopped") {
                return respond({ error: "Session already active" }, 409);
            }

            session = {
                session_id: `mock-session-${++sequence}`,
                interface_id: body.interface_id,
                state: "running",
                can_stop: true,
                elapsed_seconds: 0,
                completed_window_count: 0,
                queue_depth: 0,
                queue_capacity: 1,
                current_window: {
                    index: 1,
                    capture_status: "running"
                },
                recent_windows: [],
                last_gap: null,
                error: null
            };

            const response = status();

            acceptedStarts.set(body.request_id, {
                interfaceId: body.interface_id,
                response: structuredClone(response)
            });

            return respond(response, 201);
        }

        if (
            method === "POST" &&
            session &&
            path === ENDPOINTS.stop(session.session_id)
        ) {
            session.state = "stopped";
            session.can_stop = false;
            session.current_window = null;

            return respond(status());
        }

        return respond({ error: "Unknown mock endpoint" }, 404);
    }

    return Object.freeze({
        transport,

        simulateFailure() {
            failNext = true;
        },

        getRequests() {
            return structuredClone(requests);
        },

        setSession(values) {
            if (!session) {
                throw new Error("No mock session exists.");
            }

            session = {
                ...session,
                ...structuredClone(values)
            };
        }
    });
}