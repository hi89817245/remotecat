package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/hi89817245/remotecat/internal/server"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", envOr("REMOTECAT_LISTEN", ":8821"), "HTTP listen address")
	webhookSecret := flag.String("webhook-secret", envOr("REMOTECAT_WEBHOOK_SECRET", "gscc-remotecat-webhook-key-2026"), "AES-256-GCM + HMAC shared secret")
	adminToken := flag.String("admin-token", envOr("REMOTECAT_ADMIN_TOKEN", "gscc-remotecat-admin-2026"), "Admin console API token")
	distDir := flag.String("dist-dir", envOr("REMOTECAT_DIST_DIR", "./dist"), "Release artifacts directory for download center")
	lineOA := flag.String("line-oa", envOr("REMOTECAT_LINE_OA", "@gscc_support"), "Support LINE@ ID shown on client mini-window")
	supportURL := flag.String("support-url", envOr("REMOTECAT_SUPPORT_URL", "https://hwoo.xdove.win/call/musle"), "Support QR URL")
	derpHost := flag.String("derp-host", envOr("REMOTECAT_DERP_HOST", "derp.xdove.win"), "Self-hosted DERP relay hostname")
	flag.Parse()

	srv := server.New(server.Config{
		WebhookSecret: *webhookSecret,
		AdminToken:    *adminToken,
		DistDir:       *distDir,
		LineOA:        *lineOA,
		SupportURL:    *supportURL,
		DERPHost:      *derpHost,
		Version:       "0.2.0",
	})

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("RemoteCat Hub v0.2.0 listening on %s (dist=%s, derp=%s)", *listen, *distDir, *derpHost)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
