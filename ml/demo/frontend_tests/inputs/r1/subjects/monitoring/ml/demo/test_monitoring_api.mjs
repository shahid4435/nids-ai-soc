import test from "node:test";
import assert from "node:assert/strict";

import {
    createMonitoringClient,
    parseStatus,
    displayCount,
    ENDPOINTS
} from "./static/monitoring-api.mjs";

import {
    createMonitoringController
} from "./static/monitoring-controller.mjs";

import {
    createMonitoringMock
} from "./static/monitoring-mock.mjs";

async function setup(t) {
    const mock = createMonitoringMock();
    const client = createMonitoringClient(mock.transport);

    let sequence = 0;

    const controller = createMonitoringController({
        client,
        makeRequestId: () => `request-${++sequence}`,
        pollMs: 60000
    });

    t.after(() => controller.disconnect());

    await controller.connect();

    return { mock, client, controller };
}

test("Loads synthetic interfaces", async t => {
    const { controller } = await setup(t);

    assert.equal(controller.snapshot().interfaces.length, 2);
});

test("Rejects invalid interface selection", async t => {
    const { controller } = await setup(t);

    assert.equal(controller.selectInterface("invalid"), false);
});

test("Start requires interface selection", async t => {
    const { controller } = await setup(t);

    assert.equal(await controller.start(), false);
});

test("Starts and stops monitoring", async t => {
    const { controller } = await setup(t);

    controller.selectInterface("mock-eth0");

    assert.equal(await controller.start(), true);
    assert.equal(controller.snapshot().status.captureState, "running");
    assert.equal(controller.snapshot().status.canStart, false);
    assert.equal(controller.snapshot().status.canStop, true);

    assert.equal(await controller.stop(), true);
    assert.equal(controller.snapshot().status.captureState, "stopped");
    assert.equal(controller.snapshot().status.canStop, false);
});

test("Prevents duplicate start requests", async t => {
    const { controller, mock } = await setup(t);

    controller.selectInterface("mock-eth0");

    const results = await Promise.all([
        controller.start(),
        controller.start()
    ]);

    assert.deepEqual(results, [true, false]);

    const starts = mock.getRequests().filter(
        r => r.method === "POST" &&
             r.path === ENDPOINTS.sessions
    );

    assert.equal(starts.length, 1);
});

test("Reuses request ID after failure", async t => {
    const { controller, mock } = await setup(t);

    controller.selectInterface("mock-eth0");
    mock.simulateFailure();

    assert.equal(await controller.start(), false);
    assert.equal(controller.snapshot().stale, true);

    await controller.refresh();

    assert.equal(await controller.start(), true);

    const starts = mock.getRequests().filter(
        r => r.method === "POST" &&
             r.path === ENDPOINTS.sessions
    );

    assert.equal(starts.length, 2);
    assert.equal(
        starts[0].body.request_id,
        starts[1].body.request_id
    );
});

test("Zero and unavailable remain distinct", () => {
    assert.equal(displayCount(0), 0);
    assert.equal(displayCount(null), "Unavailable");
    assert.equal(displayCount(undefined), "Unavailable");
    assert.equal(displayCount(-1), "Unavailable");
});

test("Capture and analysis states are independent", async t => {
    const { controller, mock } = await setup(t);

    controller.selectInterface("mock-eth0");
    await controller.start();

    mock.setSession({
        state: "paused",
        recent_windows: [
            { index: 1, analysis_status: "running" }
        ],
        last_gap: {
            seconds: null,
            reason: "backlog"
        }
    });

    await controller.refresh();

    const status = controller.snapshot().status;

    assert.equal(status.captureState, "paused");
    assert.equal(status.analysisState, "running");
    assert.equal(status.collectionGap.reason, "backlog");
});

test("Recovers from temporary status failure", async t => {
    const { controller, mock } = await setup(t);

    mock.simulateFailure();

    assert.equal(await controller.refresh(), false);
    assert.equal(controller.snapshot().stale, true);

    assert.equal(await controller.refresh(), true);
    assert.equal(controller.snapshot().stale, false);
    assert.equal(controller.snapshot().error, null);
});

test("Rejects unsupported response schema", () => {
    assert.throws(() => parseStatus({
        schema_version: "unknown"
    }));
});

test("Authentication denial clears monitoring state", async t => {
    const client = createMonitoringClient(async () => ({
        status: 401,
        body: { error: "Unauthorized" }
    }));

    const controller = createMonitoringController({ client });

    t.after(() => controller.disconnect());

    assert.equal(await controller.connect(), false);
    assert.equal(controller.snapshot().active, false);
    assert.equal(controller.snapshot().status, null);
    assert.deepEqual(controller.snapshot().interfaces, []);
});

test("Disconnected controller rejects delayed response", async t => {
    let resolveStatus;

    const client = {
        getInterfaces: async () => ({ interfaces: [] }),
        getStatus: () => new Promise(resolve => {
            resolveStatus = resolve;
        })
    };

    const controller = createMonitoringController({ client });

    t.after(() => controller.disconnect());

    const pending = controller.connect();

    await Promise.resolve();

    controller.disconnect();

    resolveStatus({ canStart: true });

    assert.equal(await pending, false);
    assert.equal(controller.snapshot().status, null);
});