import {
    createMonitoringClient,
    displayCount
} from "./monitoring-api.mjs";

import {
    createMonitoringController
} from "./monitoring-controller.mjs";

import {
    createMonitoringMock
} from "./monitoring-mock.mjs";

export function mountMonitoringUI(root,{transport,getAuth,canMutate=()=>true,navigate=()=>{},synthetic=!transport}={}) {
    const mock = synthetic ? createMonitoringMock() : null;
    const client = createMonitoringClient(transport ?? mock.transport,{getAuth});

    root.innerHTML = `
        <section aria-label="Monitoring API preview">
            <h2>Monitoring</h2>
            <p>${synthetic ? "Mock mode — synthetic data only. No live capture or backend requests." : "Status from the local service. Capture requires explicit authorization and Start."}</p>

            <label for="monitoring-interface">
                Network interface
            </label>

            <select id="monitoring-interface" disabled>
                <option value="">Select interface</option>
            </select>

            <button id="monitoring-start" disabled>
                Start monitoring
            </button>

            <button id="monitoring-stop" disabled>
                Stop monitoring
            </button>

            <button id="monitoring-refresh">
                Refresh / Retry
            </button>

            <button id="monitoring-failure" ${synthetic?"":"hidden disabled"}>
                Simulate failure
            </button>

            <p id="monitoring-message"
               role="status" tabindex="-1"
               aria-live="polite">
                Loading monitoring status...
            </p>

            <dl>
                <dt>Capture state</dt>
                <dd id="monitoring-capture">Unavailable</dd>

                <dt>Analysis state</dt>
                <dd id="monitoring-analysis">Unavailable</dd>

                <dt>Current or latest window</dt>
                <dd id="monitoring-window">Unavailable</dd>

                <dt>Packet count</dt>
                <dd id="monitoring-packets">Unavailable</dd>

                <dt>Completed windows</dt>
                <dd id="monitoring-completed">Unavailable</dd>

                <dt>Elapsed seconds</dt>
                <dd id="monitoring-elapsed">Unavailable</dd>

                <dt>Analysis queue</dt>
                <dd id="monitoring-queue">Unavailable</dd>

                <dt>Collection gap</dt>
                <dd id="monitoring-gap">Unavailable</dd>
            </dl>
            <p id="monitoring-reason" class="small muted"></p>
            <button id="monitoring-open" type="button" disabled>Open completed investigation</button>
        </section>
    `;

    const get = id =>
        root.querySelector(`#monitoring-${id}`);

    function render(state) {
        const status = state.status;
        const blocked = state.busy || state.stale || !canMutate();
        const select = get("interface");

       const catalogKey = JSON.stringify(state.interfaces);

if (select.dataset.catalogKey !== catalogKey) {
    select.replaceChildren(
        new Option("Select interface", "")
    );

    for (const item of state.interfaces) {
        select.add(new Option(item.label, item.id));
    }

    select.dataset.catalogKey = catalogKey;
}

        select.value = state.selectedInterface;

        select.disabled =
    blocked || state.pendingStart || !status?.canStart;

        get("start").disabled =
            blocked ||
            !status?.canStart ||
            !state.selectedInterface;

        get("stop").disabled =
            blocked || !status?.canStop;

        get("refresh").disabled = state.busy;
        get("failure").disabled = !synthetic || state.busy;

        get("message").textContent =
            state.error ||
            (state.busy
                ? "Updating monitoring status..."
                : state.stale
                    ? "Monitoring status unavailable."
                    : synthetic ? "Synthetic monitoring status updated." : "Monitoring status updated.");

        const visible = state.stale ? null : status;
        get("reason").textContent = [state.unavailableReason,visible?.unavailableReason,visible?.stateReason,visible?.error?.message].filter(v=>typeof v==="string"&&v).join(" · ");
        get("open").disabled = state.stale || state.busy || !visible?.latestCompletedRunId;

        const window =
            visible?.currentWindow ??
            visible?.latestWindow;

        get("capture").textContent =
            visible?.captureState ?? "Unavailable";

        get("analysis").textContent =
            visible?.analysisState ?? "Unavailable";

        get("window").textContent =
            window?.index ?? "Unavailable";

        get("packets").textContent =
            displayCount(window?.packet_count);

        get("completed").textContent =
            displayCount(visible?.completedWindows);

        get("elapsed").textContent =
            displayCount(visible?.elapsedSeconds);

        get("queue").textContent =
            `${displayCount(visible?.queueDepth)} / ` +
            `${displayCount(visible?.queueCapacity)}`;

        get("gap").textContent =
            visible?.collectionGap
                ? `${visible.collectionGap.reason ?? "Unknown"} — ` +
                  `${displayCount(visible.collectionGap.seconds)} seconds`
                : visible
                    ? "No gap reported"
                    : "Unavailable";
    }

    const controller = createMonitoringController({
        client,
        onChange: render,
pollMs: 2000
    });

    get("interface").addEventListener("change", event => {
        controller.selectInterface(event.target.value);
    });

    get("start").addEventListener("click", () => {
        if(canMutate()){controller.start();if(get("start").disabled&&typeof document!=="undefined"&&document.activeElement===get("start"))get("message").focus();}
    });

    get("stop").addEventListener("click", () => {
        if(canMutate()){controller.stop();if(get("stop").disabled&&typeof document!=="undefined"&&document.activeElement===get("stop"))get("message").focus();}
    });

    get("refresh").addEventListener("click", () => {
        if (controller.snapshot().active) {
            controller.refresh();
        } else {
            controller.connect();
        }
    });

    get("failure").addEventListener("click", () => {
        if(mock){mock.simulateFailure();controller.refresh();}
    });

    get("open").addEventListener("click",()=>{
        const s=controller.snapshot();
        if(!s.stale&&!s.busy&&s.status?.latestCompletedRunId)navigate(s.status.latestCompletedRunId);
    });
    controller.connect();
    const cleanup=()=>controller.disconnect();
    cleanup.render=()=>render(controller.snapshot());
    return cleanup;
}