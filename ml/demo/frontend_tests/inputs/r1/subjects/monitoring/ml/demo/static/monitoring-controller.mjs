export function createMonitoringController({
    client,
    onChange = () => {},
    makeRequestId = () => crypto.randomUUID(),
    pollMs = 2000
}) {
    let generation = 0;
    let timer = null;
    let pendingStart = null;
    let pendingStopSessionId = null;
    let catalogRetry = true;
    let retryDelay = null;

    let state = {
        interfaces: [],
        selectedInterface: "",
        status: null,
        busy: false,
        stale: true,
        error: null,
        active: false
    };

    function snapshot() {
        return structuredClone(state);
    }

    function update(values) {
        state = { ...state, ...values };
        onChange(snapshot());
    }

    function schedule() {
        clearTimeout(timer);

        if (state.active) {
            timer = setTimeout(refresh, retryDelay ?? pollMs);
            retryDelay = null;
        }
    }

    async function execute(operation) {
        if (!state.active || state.busy) return false;

        clearTimeout(timer);
        const current = generation;

        update({ busy: true, error: null });

        try {
            const result = await operation(current);

            if (current !== generation) return false;

            update({ ...result, stale: false, pendingStart: Boolean(pendingStart) });
            return true;

        } catch (error) {
            if (current === generation) {
                const denied = [401, 403].includes(error.status);
                const hint = error.retryAfter;
                if (hint != null) {
                    const n = /^\d+$/.test(String(hint)) ? Number(hint)*1000 : Date.parse(hint)-Date.now();
                    if (Number.isFinite(n)) retryDelay = Math.min(2147483647, Math.max(pollMs,n));
                }

                update({
                    error: denied
                        ? "Authentication or permission required."
                        : "Monitoring request failed. Refresh or retry.",
                    stale: true,
                    pendingStart: Boolean(pendingStart),
                    ...(denied ? {
                        status: null,
                        interfaces: [],
                        selectedInterface: "",
                        active: false
                    } : {})
                });

                if (denied) {pendingStart = null;pendingStopSessionId=null;}
            }

            return false;

        } finally {
            if (current === generation) {
                update({ busy: false });
                schedule();
            }
        }
    }

    function refresh() {
        return execute(async current => {
            let catalog = null;
            if (catalogRetry || !state.interfaces.length || state.unavailableReason) {
                catalog = await client.getInterfaces();
                if(current === generation) catalogRetry = false;
            }
            const status = await client.getStatus();
            if(current===generation && pendingStopSessionId && status.canStart && !status.canStop &&
                (status.sessionId===pendingStopSessionId || status.sessionId===null)) {
                pendingStart=null;pendingStopSessionId=null;
            }
            if (current === generation && pendingStart && status.sessionId &&
                status.sessionId !== pendingStart.previousSessionId &&
                status.interfaceId === pendingStart.interfaceId && !status.canStart) {
                pendingStart = null;
            }
            const interfaces = catalog?.interfaces ?? state.interfaces;
            return {status, ...(catalog ? {interfaces, unavailableReason:catalog.unavailableReason,
                selectedInterface:interfaces.some(i=>i.id===state.selectedInterface)?state.selectedInterface:""} : {})};
        });
    }

    function connect() {
        if (state.active) return refresh();
        generation++;
        catalogRetry = true;
        update({ active: true, stale: true });
        return refresh();
    }

    function selectInterface(id) {
        if (
            state.stale ||
            pendingStart ||
            !state.status?.canStart ||
            !state.interfaces.some(item => item.id === id)
        ) return false;

        update({ selectedInterface: id });
        return true;
    }

    function start() {
        if (
            !state.active ||
            state.busy ||
            state.stale ||
            !state.status?.canStart ||
            !state.interfaces.some(
                item => item.id === state.selectedInterface
            )
        ) return Promise.resolve(false);

        if (!pendingStart) {
            pendingStart = {
                interfaceId: state.selectedInterface,
                requestId: makeRequestId(),
                previousSessionId: state.status.sessionId
            };
        }

        const request = pendingStart;

        return execute(async current => {
            const status = await client.start(
                request.interfaceId,
                request.requestId
            );

            if (current === generation) {
                pendingStart = null;
            }

            return { status };
        });
    }

    function stop() {
        if (
            !state.active ||
            state.busy ||
            state.stale ||
            !state.status?.canStop ||
            !state.status.sessionId
        ) return Promise.resolve(false);

        const sessionId = state.status.sessionId;
        pendingStopSessionId=sessionId;

        return execute(async current => {
            const status = await client.stop(sessionId);
            // A successful Stop with authoritative restart capability retires any unresolved Start.
            if(current===generation && (status.sessionId===sessionId||status.sessionId===null) && status.canStart && !status.canStop){pendingStart=null;pendingStopSessionId=null;}
            return {status};
        });
    }

    function disconnect() {
        generation++;
        clearTimeout(timer);
        pendingStart = null;
        pendingStopSessionId=null;
        catalogRetry = true;
        retryDelay = null;

        update({
            active: false,
            pendingStart:false,
            busy: false,
            stale: true,
            interfaces: [],
            selectedInterface: "",
            status: null,
            error: null
        });
    }

    return Object.freeze({
        connect,
        refresh,
        selectInterface,
        start,
        stop,
        disconnect,
        snapshot
    });
}