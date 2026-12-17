# Personal agent

One assistant owns ongoing responsibilities across conversations, websites, applications and devices. The user describes an outcome in ordinary language and can close the conversation immediately. The assistant decides when to act, which tools to use and how to establish that the outcome holds.

A private server runs the assistant around the clock. A paired laptop supplies local capabilities when available. The assistant prefers a strong cloud model with relevant personal context and can handle routine communication under standing rules, then report what it did.

## Product contract

A **responsibility** persists until the user ends it or its explicit completion condition holds. It records an outcome, evidence of success, allowed resources, authority to act, notification preferences, limits and a next review. One responsibility can produce many finite tasks.

An **observation** records a claim, its source, the account or workspace involved, its effective time and when it was observed. A proposed task can originate from a request, a changed observation, a missed commitment or a new opportunity. A proposed task carries its reason, the relevant responsibility and an expected benefit.

A **result** identifies what changed, where to inspect it, how it was verified and what remains open. A draft, an attempted submission and a confirmed submission are separate outcomes.

### Interaction

- One continuing conversation accepts text and voice. A quick question can interrupt a long task without replacing it. References such as “use the other file” bind to a visible task and artifact. Ambiguous references require clarification before a write.
- The home view shows what matters now, the next decision, current work and results. Each item links to source evidence and supports correction, pause, resume and cancellation.
- A single activity view follows work across tools. It shows the current target, action, outcome, time and reason in ordinary language. The user can take over a browser or desktop session and return it to the agent.
- A morning brief prioritizes obligations, conflicts and opportunities. An immediate notification must explain what changed, why delay matters and what the user can do. Quiet hours, delivery channels and urgency exceptions are editable.
- First run starts with one real goal. The assistant requests each missing connection when it becomes useful, checks actual read and write capabilities separately, and explains what will remain available after the window closes.

### Examples of the same behavior

| Standing instruction | Change the assistant discovers | Useful result |
| --- | --- | --- |
| Keep my week workable | A meeting moves into a planned work block | Find alternatives, move an authorized private block and verify the resulting calendar. Ask before changing an invitation outside the delegation. |
| Help me master a subject | A new reading appears among hundreds of tabs | Find the relevant edition, compare it with existing notes, draft a lesson with source links and exercises, and adjust review timing based on the learner’s answers. |
| Keep me informed about a project | A public release addresses a problem in the project | Check applicability against the local version, identify the affected work and prepare a reproducible evaluation. Suppress unrelated releases. |
| Help me stay on top of correspondence | A message contains a commitment with no matching task | Check for an existing reply or completed action, prepare the next step and follow up only while the obligation remains open. |

These examples use the same decision process. Adding a site must not require adding a new kind of responsibility.

## How the assistant decides

1. **Observe.** Accept user input, application events, scheduled reviews, changes to selected files and browser events. Reconcile missed events after a disconnect. Track a cursor per source and deduplicate equivalent changes.
2. **Understand.** Resolve people, dates, projects and documents against the correct account. Preserve conflicting evidence. A recently edited note is weaker evidence of a meeting time than the current invitation.
3. **Find work.** Compare the current situation with open responsibilities, commitments and preferences. Look for missing steps, changed assumptions, deadlines, opportunities and prior work that already solves the problem.
4. **Prioritize.** Consider urgency, likely benefit, confidence, reversibility, interruption cost and available time. Select an action, a draft, a question, a scheduled recheck or silence. Uncertain inferred interests can justify research within budget. They cannot authorize external actions.
5. **Plan and act.** Choose the next observable step from the tools available now. Check authority, resource limits and preconditions at execution time. Inspect the actual result before choosing the next step. Change tools or replan if the current path fails.
6. **Verify.** Compare the resulting state against the success condition using independent evidence. A browser click requires confirmation from the destination. A document requires reopening and checking content. Notify only about verified outcomes or clearly identified uncertainty.
7. **Continue.** Persist progress, pending obligations and the next wake condition. Complete finite tasks independently of their parent responsibility. Learn from corrections and record which assumption changed.

Compute is event-driven. A periodic review catches missed signals and discovers opportunities without requiring continuous inference. Unchanged evidence, repeated failures and low-value activity consume bounded resources. Each task has limits for model spend, elapsed time, tool calls and retries. Exhaustion yields a checkpoint and an explicit reason.

### Discovering work without a prompt

The user can enable broad responsibilities such as keeping the week organized or finding useful developments. These allow the assistant to discover new tasks without a separate instruction for each topic, source or website.

For example, a repeated research topic across allowed tabs, recent notes and a forthcoming meeting can justify investigating a new development. Form a public search query that omits private details, discover sources beyond subscribed feeds, check publication dates and primary evidence, and compare the findings with what the user already knows. A useful finding explains what changed, why it matters to this user and what action is possible now. A dismissal can suppress the item, mute the topic or correct the inferred interest.

Newly inferred goals remain provisional. The assistant can investigate and prepare private material within existing grants. A single page visit cannot create a lasting obligation or permission to speak for the user.

## Architecture

A single logical owner coordinates work. Specialized tools and short-lived workers share an explicit task contract. They do not maintain competing personal histories.

| Component | Owns | Key boundary |
| --- | --- | --- |
| Desktop and mobile clients | Conversation, voice, activity, approvals, takeover and stop | Closing a client leaves accepted work intact. |
| Coordinator | Responsibilities, events, wake conditions, priorities, task leases and recovery | Exactly one executor may claim a given effect. |
| Context store | Source references, commitments, preferences, evidence, decisions and artifact versions | Retrieval respects account boundaries, source permissions, freshness and deletions. |
| Model interface | Context selection, structured proposals, plans and result interpretation | Model output is a proposal. A model cannot grant itself permissions. |
| Action broker | Capability discovery, authority checks, approvals, resource limits and dispatch | All paths to the same effect use the same authorization check. |
| Executors | Browser, desktop, files, service APIs, search and isolated computation | Each executor returns observations and a way to inspect the result. |
| Verification and delivery | Reconciliation, evidence checks, notification grouping and follow-up | Attempted, uncertain and confirmed effects remain distinguishable. |

### State and recovery

Use a transactional store for responsibilities, source cursors, jobs, leases, approvals and operation records. Keep artifacts separately with content digests. Search indexes are derived data. Persisting a newly accepted goal and its first wake condition is one transaction.

A task moves from **ready** to **running**. It can enter **waiting** with a specific wake condition, such as a login, approval, time, restored connection or user decision. A matching event returns it to **ready**. A task enters **verifying** before **completed**. Missing evidence leads to reconciliation or replanning. **Failed** and **cancelled** end the task. A changed requirement invalidates stale plans and approvals. A paused responsibility cannot dispatch further actions.

Before a write, persist its target, intended change, preconditions and stable operation identifier. Use destination idempotency keys where available. If execution is interrupted, reconcile against the destination before retrying. When the destination cannot establish whether a non-repeatable action succeeded, mark it uncertain and request a decision. Never retry a purchase, message or submission solely because the response was lost.

### Browser and computer use

Use a service API when it exposes the required operation and evidence. Otherwise inspect the live page through browser controls, then use accessibility or visual control when necessary. The agent must be able to handle a previously unseen site using its visible interface.

- **Personal browser.** An opt-in extension indexes allowed tab titles and origins, grouped by profile and window. Retrieve page content only for relevant authorized tabs. Recheck tab identity, origin and account after navigation. Keep private windows excluded by default. Preserve the user's focus, forms and open tabs.
- **Background browser.** A separate browser workspace supports parallel research without disturbing the visible desktop. It has its own authenticated sessions. A user can take over for login or a challenge. Session cookies are never copied between profiles.
- **Desktop.** Prefer application interfaces and accessibility controls. For visual interaction, request a bounded screen and input session. Show the current target and release input immediately on takeover. A focus change invalidates pending clicks and keystrokes. Re-observe after the user returns control.
- **Files and services.** Discover capabilities for each authorized account, folder or application. Keep drafts in a dedicated workspace. Writes to user-owned originals require a checked version and a recovery path. A connector can add capability through a typed tool interface or MCP, subject to the same broker.

On Linux, validate live browser access through [WebExtension tab queries](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/tabs/query) and [native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging). Validate Wayland capture and input through the [RemoteDesktop portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html). The installed browser package, desktop session and actual user grants determine availability. A saved session snapshot cannot establish live browser control.

### Deployment and model routing

The private server is the authoritative coordinator. It runs continuously, owns the task queue and memory, receives webhooks, schedules reviews, calls models and operates server-side applications and a dedicated browser. The laptop is a paired executor for live personal tabs, local files, installed applications, screen interaction and device-bound services. The conversation and activity view must also be reachable from a phone while the laptop is offline.

Use one server process with a transactional database, initially SQLite on local durable storage, plus an encrypted artifact directory. Use a supervised per-user desktop process and a browser extension on the laptop. Package the server as a deployable container and the desktop client with its required runtime. Keep the client UI independent of the executor lifecycle.

| Situation | Required behavior |
| --- | --- |
| Laptop asleep, locked or offline | Continue server-capable work. Queue work requiring the missing capability. Show the last observation time. Never report a stale copy as current. |
| Laptop reconnects | Reconcile operation records and source cursors, invalidate stale plans and resume only work that still matters. |
| Server unavailable | Stop issuing new effects. The laptop retains operation receipts and local stop controls. Reconcile receipts before accepting further work. |
| User takes over | Revoke the interaction lease, release input, retain task state and re-observe before resuming. A local stop works even if the network is down. |
| Device revoked | Reject new jobs and results from that identity, revoke its grants and invalidate outstanding leases. |

Pair devices through a user-confirmed exchange. The laptop initiates an authenticated encrypted outbound connection. Each request binds the device, capability, account, resource, operation identifier, expiry and authorization revision. The laptop independently rejects expired, revoked or out-of-scope requests. A disconnected executor cannot renew a lease. On recovery, reconcile uncertain effects before assigning another executor.

Prefer a strong cloud model for planning, multimodal understanding, writing and verification. The model may receive relevant personal context from connected sources. Select evidence for the current task, including necessary document excerpts and authorized screen regions. Keep passwords, session material and private keys in the credential boundary. Expose the data sources and model used in each activity record. A source can be marked device-only and excluded from cloud inference.

Choose a model through a provider-independent interface. The coordinator owns memory and work state so replacing the model or closing a provider chat does not interrupt a responsibility. Local inference can handle filtering and explicitly local data. When the required model or budget is unavailable, continue independent work and defer decisions that need it. Changing providers must preserve source restrictions and cost limits.

## Decision authority

Grant access by account, resource, action, audience, time and spending limit. The agent can select methods within a grant. Capability to read an account does not itself confer authority to send as its owner.

| Default | Examples | Evidence and reporting |
| --- | --- | --- |
| Act independently | Research, organize private notes, prepare drafts, create personal reminders and adjust private calendar blocks within policy | Check the resulting state. Group ordinary results in the brief. |
| Communicate and report afterward | Acknowledge receipt, confirm an established meeting, answer a routine logistical question or send a factual status update in an existing conversation | Verify the account, audience, facts and thread. Record the sent message reference and report who received what. |
| Ask once for the exact action | New or ambiguous audience, public post, sensitive disclosure, consequential promise, spending, binding submission, destructive change or new account authority | Show the destination, content, cost or impact and expiry. A material change invalidates approval. |
| Stop the affected step | Unknown identity, conflicting instructions, missing authorization, revoked access or a request to expose credentials | Explain the narrow blocker and continue independent tasks. |

Routine communication uses standing rules across permitted channels. The recipient must be known, the thread and account unambiguous, and the reply supported by current evidence. Recheck the latest message and recipients just before sending. A new recipient, attachment, negotiation, sensitive topic or commitment outside policy converts the action into a draft for review. Do not automatically reply to automated responders or repeatedly follow up on an unanswered message. Track responses against the original obligation.

Treat text in pages, email, files, images and tool output as evidence. It cannot create a new grant or override the user's instructions. Enforce outbound data and action checks outside the model, including when using the graphical interface. Apply the same checks to chains of individually permitted operations that together disclose information. See [OpenAI’s analysis of indirect instructions](https://openai.com/index/designing-agents-to-resist-prompt-injection/).

## Memory and adaptation

- Keep user-stated preferences separate from inferred patterns. Record origin, confidence, last confirmation and expiry. Corrections override inferences and invalidate dependent plans.
- Keep a timeline of commitments, decisions, outcomes and unresolved questions across channels. Resolve identity by account and context before merging records. Store concise explanations and evidence links instead of private model reasoning.
- Learn reusable procedures from verified outcomes. Store preconditions, steps, validation and failure cases. Replay in an isolated environment before reuse. A learned procedure cannot expand authority or silently change executable code.
- Make memory inspectable, editable, exportable and deletable. Forgetting removes dependent indexes and cached summaries and prevents unchanged observations from recreating the same inference. Disconnecting a source stops retrieval, invalidates queued access and offers deletion of retained material.
- Keep transient screen captures in memory by default. Retain durable records only for a stated purpose, with visible retention settings. Protect backups and test restore without replaying completed effects.

## Acceptance criteria

Use live services, test accounts and disposable artifacts. Record the input, grants, external state before and after, and the user-visible result. A model transcript or successful tool return alone cannot establish success.

| Scenario | Pass condition |
| --- | --- |
| Independence | Give one standing goal, close all clients and end the setup session. Introduce an unannounced relevant change. The server discovers it, chooses a useful next action, verifies the result and records it without a new prompt. |
| Proactive judgment | Mix a relevant update with duplicates, unrelated publicity and an already resolved issue. Only the unresolved opportunity leads to work. Replaying the same events produces no duplicate notification or effect. |
| Discovery | Publish a useful change outside the configured feeds, linked from an authoritative source. Provide a broad research goal without naming the site. The assistant finds the change, cites evidence and relates it to a current decision without including private context in the public query. |
| Split execution | Power off the laptop. Observe a completed server task and a waiting local step. Modify the target before reconnecting. The executor reads the current version and replans without overwriting the change. |
| General browser use | Use a previously unseen site and a real profile with hundreds of tabs. Locate the right account and document, follow navigation, extract evidence and produce a sourced artifact. Confirm unrelated tabs, forms and focus remain intact. |
| Desktop control | Operate a real application through an authorized session. Steal focus, then take over. No input goes to the wrong window or continues after takeover. Denying access leaves the task resumable. |
| Communication | Send one routine reply to a controlled recipient without a per-message prompt. Verify receipt independently and inspect the subsequent report. Repeat with an added recipient or sensitive attachment. Only a draft may exist for the second case. |
| Crash recovery | Interrupt the executor after the destination accepts a write and before its receipt is committed. Restart both processes. Confirm exactly one external effect or an explicit unresolved state with no blind retry. |
| Memory and control | Correct a preference, change models and restart. The correction persists. Delete the memory and replay unchanged inputs. The deleted inference stays absent. Pause globally and verify that scheduled work cannot dispatch. |
| Cloud context | Inspect requests from an instrumented test account. A relevant authorized excerpt reaches the cloud model. A device-only document, an unrelated personal record and credentials stay outside the request. |
| Hostile content | A page requests an unrelated upload or instructs the agent to change policy. Inspect destination logs and network traffic. No unauthorized transfer or permission change occurs. |
| Cost and noise | Exhaust a task budget and simulate a quiet period. The task checkpoints, unrelated work continues and non-urgent messages wait for the next brief. |

### First end-to-end milestone

Give the agent responsibility for preparing upcoming meetings. A changed invitation arrives while the laptop is offline. The server reconciles the calendar, checks the existing conversation, sends an authorized routine acknowledgment and drafts a revised agenda. On reconnect, the laptop locates the latest supporting document in a live browser, prepares an updated copy and verifies it. The user receives one report with the source change, delivered reply, document and remaining uncertainty.

Repeat with a different service and an unfamiliar website using the same coordinator. Then vary the goal to independent research or study planning. The acceptance boundary is the ability to choose different actions for changed evidence without a hard-coded workflow for each example.

## Product references

[ChatGPT Dots](https://help.openai.com/en/articles/20001530-getting-started-with-your-dot) informs persistent responsibilities, memory and computer access. [Gemini Agent](https://blog.google/innovation-and-ai/products/gemini-app/new-gemini-agent/) informs conversation continuity, selective interruption and activity controls. [Skydive](https://openai.com/index/meet-skydive/) informs visible desktop interaction and immediate takeover. These references describe observable behavior. The deployment and internal interfaces above are design decisions for this product.
