package tailcat

import (
	"strings"
	"testing"
)

func TestServeConfigRequiresAllowKey(t *testing.T) {
	cfg := ServeConfig{}
	if _, err := cfg.BuildServeArgs(); err == nil {
		t.Fatalf("expected error when ControllerAllowKey is empty")
	}

	bad := ServeConfig{ControllerAllowKey: "invalid-key"}
	if _, err := bad.BuildServeArgs(); err == nil {
		t.Fatalf("expected error for malformed nodekey")
	}

	ok := ServeConfig{
		ControllerAllowKey: "nodekey:0123456789abcdef0123456789abcdef",
		DERPMapURL:         "https://derp.xdove.win/derpmap.json",
		KeyPath:            "/tmp/test.private.json",
	}
	args, err := ok.BuildServeArgs()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "serve --allow=nodekey:0123456789abcdef0123456789abcdef --log all") {
		t.Fatalf("expected --allow before target all, got: %v", args)
	}
	if !strings.Contains(joined, "--derpmap-url=https://derp.xdove.win/derpmap.json") {
		t.Fatalf("missing --derpmap-url in args: %v", args)
	}
}

func TestBuildGenKeyArgsCustomDERP(t *testing.T) {
	args := BuildGenKeyArgs("/tmp/s.private.json", "derp.xdove.win", false)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--region=derp.xdove.win") {
		t.Fatalf("expected custom DERP region flag, got: %v", args)
	}
}
