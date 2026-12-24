# PeelSight browser teacher demo

## Start — one terminal

```sh
# From the repository root in an authorized demo environment
venv/bin/python -B -m ml.peelsight.teacher_demo
```

Use an initialized demo workspace with valid local operator credentials.
Wait for Chrome to open `http://127.0.0.1:8766/signin`. Startup validates saved
evidence and reports first. Keep the terminal open; browser mode needs no terminal
login prompts, FTP service, administrator authorization or BPF changes.

## Browser activity

1. Enter username **operator**.
2. Submit an intentionally incorrect password **six times within sixty seconds**.
3. Enter the existing correct operator password and select **Sign in**.

Expect rejection of the incorrect passwords and an overview after successful
sign-in. Neither outcome starts or selects a new NIDS run. The launcher leaves
private authentication journaling disabled. The server only enables that
journal with an explicit `--web-auth-session`. A session-qualified sign-in
link must match an active journal or the server returns HTTP 409.
Normal authentication, throttling and platform logging remain in effect.
Existing network runs may still be visible. Historical authentication runs
require explicit selection and allow authorized reads and existing exports only.

Use a separate approved FTP capture for investigation, analyst review and
report generation. See the [access controls](controlled_access_hardening.md)
and [network evidence boundary](../project_knowledge/architecture.md#network-evidence-and-platform-history).

## Stop

Press **Ctrl+C** in the launcher terminal. Restart the same command for a fresh
sign-in sequence. Evidence and reports remain saved. Stop an existing listener
on port 8766 before starting another instance.

## FTP regression mode

```sh
venv/bin/python -B -m ml.peelsight.teacher_demo --ftp
```

This retains the previous interactive FTP flow and safe temporary BPF ownership
grant/restore. See [activity catalog](demo_activity_catalog.md). Browser mode does not touch BPF.

## Validation

The old web authentication validation JSON describes retired behavior.
Its alert, incident and review sequence no longer applies. See the
[Phase 1 evidence](../project_knowledge/project_status.md#phase-1-verification)
for the current results and browser coverage limits.
