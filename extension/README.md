# Pair a Chromium browser

1. Set `CONTINUANT_BROWSER_TOKEN` on the server and restart it. Use a random token of at least 24 printable ASCII characters without spaces. Keep it distinct from the owner and device tokens.
2. Open `chrome://extensions` in one Chromium profile. Enable **Developer mode**, select **Load unpacked** and choose this directory.
3. Open the extension options. Enter the server origin, such as `http://127.0.0.1:8080` through a local tunnel, and the browser token. Choose **Connect** and approve access to the server.
4. Add an HTTPS origin such as `https://docs.example.org` under **Permitted HTTPS Origins**. Approve the browser prompt. Use **Revoke** to remove a site.
5. Open a page on that site. In the assistant console, enable browser tabs for a request and ask about the page by title.

Pair one profile per server. If multiple profiles share a token, whichever polls first can receive the request. **Disconnect** stops polling. **Clear Saved Token** also removes the pairing token from local extension storage.

## What gets shared

The extension receives the original request and ranks open tabs locally by title and URL. It checks the exact origin, including the port, and reads text from matching pages in the background. Private windows, discarded tabs, form inputs and editable fields are excluded. The browser sends titles, filtered URLs and text excerpts to the server for model processing. Visible text and URL paths can contain personal information. Grant only sites you intend to share.

## Open a page on request

Enable **Allow opening pages** next to a permitted origin. This lets the server open URLs on that site in your signed-in browser. Page loads can use your session and trigger site behavior. Enable this only for trusted sites and servers.

In **Ask once**, enter a source URL, enable browser tabs and select **Open the source URL in a background tab if needed**. The extension reuses an exact match or opens an inactive tab. Follow-ups use the same address. Redirects to other origins halt immediately without extraction. Revoking a site or pressing **Stop Immediately** aborts active navigation with zero further extraction. Login forms, MFA prompts, and CAPTCHA challenges halt extraction immediately and hand control back to you without attempting any bypass.
