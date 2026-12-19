# Continuant

Continuant is a self-hosted personal assistant. Ask a question, follow up in the same conversation or schedule recurring checks. A server keeps working when you close the console. It can inspect public HTTPS pages, request excerpts from paired files and find relevant tabs in a paired Chromium browser.

The console supports standing preferences, global and individual pause controls, Markdown downloads and optional notifications while signed in. Dictation depends on browser support and may use a remote speech service.

Workspace memory stores searchable notes, sources and optional due dates on the server. Use the Due filter to review commitments. Notes stay separate from model prompts.

## Run a server

Build on Linux with Go 1.27.3 or later. The executable includes the web console.

```sh
CGO_ENABLED=0 go build -trimpath -o continuant .
```

Configure an OpenAI-compatible Chat Completions endpoint and a long, random owner token. Supply secrets through your service manager or a private shell environment.

| Variable | Purpose |
| --- | --- |
| `CONTINUANT_TOKEN` | Owner sign-in token, at least 24 printable ASCII bytes without spaces |
| `CONTINUANT_BASE_URL` | Provider base URL ending in `/v1` |
| `CONTINUANT_MODEL` | Model name accepted by the provider |
| `CONTINUANT_API_KEY` | Provider key if required |
| `CONTINUANT_DEVICE_TOKEN` | Optional pairing secret, distinct from the owner token, at least 24 printable ASCII bytes without spaces |
| `CONTINUANT_BROWSER_TOKEN` | Optional browser pairing secret with the same length requirements, distinct from all other tokens |
| `CONTINUANT_THINKING` | Optional `true` or `false` for providers supporting `chat_template_kwargs.enable_thinking` |
| `CONTINUANT_RP_ID` | Optional WebAuthn passkey Relying Party ID (e.g. your private HTTPS hostname) |
| `CONTINUANT_RP_ORIGINS` | Optional comma-separated allowed WebAuthn origins (e.g. `https://agent.example.org`) |
| `CONTINUANT_TRUST_PROXY_HEADERS` | Optional `true`/`false` (default `false`); enable only behind a trusted loopback HTTPS reverse proxy so passkey cookies set `Secure` via `X-Forwarded-Proto: https` |
| `CONTINUANT_ALLOW_EXTERNAL_PUSH` | Optional `true`/`false` (default `false`); enables opt-in RFC 8291 encrypted Web Push delivery |
| `CONTINUANT_PUSH_SUBJECT` | Optional `https://` or `mailto:` VAPID subject URI when external Web Push is enabled |
| `CONTINUANT_REHEARSAL_DIR` | Optional dedicated `0700` directory outside `-data` for isolated skill rehearsal workspaces |

Run `./continuant serve`, open [the console](http://127.0.0.1:8080) and sign in with the owner token. Choose **Ask once** for a single answer. Choose **Scheduled** to check a page immediately and then every minute to seven days. For example, supply a project’s public release page and ask “Which supported platforms changed since the last report?”

A follow-up supersedes work in progress. **Pause all** suspends dispatch across restarts. An unavailable model returning HTTP 503 triggers a retry after one minute. Scheduled browser checks retry at their next interval if the browser is offline. For a failed request, correct the problem and choose **Run now**.

## Data and access

Use a dedicated persistent directory with `-data` and protect it and its backups. The server retains up to 60 messages and 50 reports per conversation, each collection limited to 96 KiB. The model receives your request, standing preferences, recent context and excerpts from enabled sources. Use public URLs without credentials. Reviews can follow same-origin links before receiving private context or previous results.

For remote access, use an SSH tunnel or an HTTPS reverse proxy in front of the loopback listener. Keep the model endpoint reachable from the server for unattended checks.

## Run in a container

With the server variables exported, build the image and attach a persistent volume. The image runs as UID 65532. Use a model endpoint reachable from the container.

```sh
podman build -f Containerfile -t localhost/continuant .
podman run --rm -p 127.0.0.1:8080:8080 -v continuant-data:/state \
  -e CONTINUANT_TOKEN -e CONTINUANT_DEVICE_TOKEN -e CONTINUANT_MODEL \
  -e CONTINUANT_BASE_URL -e CONTINUANT_API_KEY -e CONTINUANT_THINKING \
  -e CONTINUANT_BROWSER_TOKEN localhost/continuant
```

## Pair a laptop

Set the same device token on both processes. The laptop needs only the device token. Run the executable on the laptop with the server's HTTPS origin and a directory containing documents you intend to share.

```sh
./continuant device -server https://agent.example.org -root ./shared-notes
```

Enable device access on the specific responsibility that needs these documents. The client polls outbound. A pending read can wait while the laptop is offline. The assistant can list eligible files and request up to 8 KiB of text per read from Markdown and plain text files. Treat the entire selected directory as accessible to the server and the configured model provider. Keep secrets and unrelated files elsewhere.

## Pair a browser

Follow the [Chromium setup guide](extension/README.md) to pair one browser profile and grant specific sites. Select **Allow permitted browser tabs** for a request and mention the title or topic of a tab. Keep the profile open while the review runs. A separate site permission allows a one-time question to open a supplied URL in a background tab.

## Contribute

Read the [runtime design](specs/001-persistent-agent/plan.md), include a regression test for behavior changes and run `go test -race ./...` and `go vet ./...` before submitting a pull request.

[MIT license](LICENSE)

Browser tasks are bound to the pairing token used at creation. Recreate them after rotating that token or upgrading from a version without pairing bindings. A one-time navigation is dispatched at most once per goal. If delivery is uncertain, check the paired browser before creating another request.
