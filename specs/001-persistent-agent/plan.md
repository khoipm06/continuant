# Runtime design

Use a single Go executable for the private server and the optional device client. A single server process owns persistent decisions. A responsive embedded web client allows the owner to manage goals without a development toolchain. The browser, cloud inference provider and connected account services remain separate trust boundaries.

## Responsibility lifecycle

An owner assigns a goal with a review interval and optional public HTTPS source. Changes to the source or an explicit review wake the planner. The planner can ask for evidence, produce a private report, propose a reply, or wait. Each call receives a bounded view of the goal, context and previous observations. Persist a next review even when there is nothing worth reporting.

The coordinator enforces separate device and owner credentials. A paired device connects outbound and answers scoped requests from a user-selected directory. When it is unavailable, persist the pending request and run independent work. On reconnection, read current evidence before constructing the final report.

## Side effects

Bind each action to a responsibility revision. Avoid external writes when authorization or outcome is unclear. Keep private results in the activity history. Require exact review for sensitive actions. An acknowledged action cannot be dispatched again on restart.

## Validation

Exercise the installed binary with a real language model and a disposable device directory. Close the UI, change the evidence, disconnect the device, restart the server and verify the result from persisted state. Repeat with another goal and a different source. Exercise permission denial, duplicate evidence and malformed model output. Additional scenarios and rollout criteria are in the [product specification](spec.md).
