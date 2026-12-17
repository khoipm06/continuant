# Continuant

Continuant is a self-hosted personal agent for recurring research and private reports. Describe a goal, choose a review interval and close the browser. The server keeps the schedule and report history. An optional laptop client supplies text from a directory you choose.

A review can inspect a public HTTPS page, request another page on the same origin before seeing private files or a previous report, read a paired document or wait for a meaningful change. The [product specification](specs/001-persistent-agent/spec.md) describes the broader design and its acceptance criteria.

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

Run `./continuant serve`, open [the console](http://127.0.0.1:8080) and sign in with the owner token. Add a responsibility such as “Summarize changes to the supported platforms since the previous report” and supply the project's public release page. Reviews run immediately and then at intervals of one minute to seven days.

Keep the server running for background reviews. A failed review stays stopped until you choose **Run now**. The server retains up to 50 reports per responsibility within a 96 KiB history budget. Identical evidence and unchanged reports are suppressed. Use a dedicated private directory on persistent storage with `-data`. Protect the state file and its backups as personal data. For remote access, place the loopback listener behind an HTTPS reverse proxy.

## Run in a container

With the server variables exported, build the image and attach a persistent volume. The image runs as UID 65532. Use a model endpoint reachable from the container.

```sh
podman build -f Containerfile -t localhost/continuant .
podman run --rm -p 127.0.0.1:8080:8080 -v continuant-data:/state \
  -e CONTINUANT_TOKEN -e CONTINUANT_DEVICE_TOKEN -e CONTINUANT_MODEL \
  -e CONTINUANT_BASE_URL -e CONTINUANT_API_KEY localhost/continuant
```

## Pair a laptop

Set the same device token on both processes. The laptop needs only the device token. Run the executable on the laptop with the server's HTTPS origin and a directory containing documents you intend to share.

```sh
./continuant device -server https://agent.example.org -root ./shared-notes
```

Enable device access on the specific responsibility that needs these documents. The client polls outbound. A pending read can wait while the laptop is offline. The assistant can list eligible files and request up to 8 KiB of text per read from Markdown and plain text files. Treat the entire selected directory as accessible to the server and the configured model provider. Keep secrets and unrelated files elsewhere.

## Contribute

Read the [runtime design](specs/001-persistent-agent/plan.md), include a regression test for behavior changes and run `go test -race ./...` and `go vet ./...` before submitting a pull request.

[MIT license](LICENSE)
