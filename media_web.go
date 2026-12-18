package main

import (
	_ "embed"
	"net/http"
)

//go:embed web/manifest.webmanifest
var embeddedManifestJSON []byte

//go:embed web/sw.js
var embeddedServiceWorkerJS []byte

//go:embed web/icon.svg
var embeddedIconSVG []byte

//go:embed web/icon-maskable.svg
var embeddedIconMaskableSVG []byte

//go:embed web/icon-192.png
var embeddedIcon192PNG []byte

//go:embed web/icon-512.png
var embeddedIcon512PNG []byte

type mediaStaticAsset struct {
	contentType  string
	cacheControl string
	extraHeaders map[string]string
	body         []byte
}

func mediaStaticAssetTable() map[string]mediaStaticAsset {
	return map[string]mediaStaticAsset{
		"/manifest.webmanifest": {
			contentType:  "application/manifest+json; charset=utf-8",
			cacheControl: "no-cache",
			body:         embeddedManifestJSON,
		},
		"/sw.js": {
			contentType:  "application/javascript; charset=utf-8",
			cacheControl: "no-cache",
			extraHeaders: map[string]string{
				"Service-Worker-Allowed": "/",
			},
			body: embeddedServiceWorkerJS,
		},
		"/web/icon.svg": {
			contentType:  "image/svg+xml; charset=utf-8",
			cacheControl: "public, max-age=3600",
			body:         embeddedIconSVG,
		},
		"/web/icon-maskable.svg": {
			contentType:  "image/svg+xml; charset=utf-8",
			cacheControl: "public, max-age=3600",
			body:         embeddedIconMaskableSVG,
		},
		"/web/icon-192.png": {
			contentType:  "image/png",
			cacheControl: "public, max-age=3600",
			body:         embeddedIcon192PNG,
		},
		"/web/icon-512.png": {
			contentType:  "image/png",
			cacheControl: "public, max-age=3600",
			body:         embeddedIcon512PNG,
		},
	}
}

type mediaWebHandler struct {
	assets map[string]mediaStaticAsset
}

func newMediaWebHandler() *mediaWebHandler {
	return &mediaWebHandler{assets: mediaStaticAssetTable()}
}

func (h *mediaWebHandler) handlesPath(path string) bool {
	if _, ok := h.assets[path]; ok {
		return true
	}
	return false
}

func (h *mediaWebHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")

	asset, ok := h.assets[r.URL.Path]
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", asset.contentType)
	w.Header().Set("Cache-Control", asset.cacheControl)
	for k, v := range asset.extraHeaders {
		w.Header().Set(k, v)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(asset.body)
	}
}
