package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	rcrypto "github.com/hi89817245/remotecat/internal/crypto"
	"github.com/hi89817245/remotecat/internal/protocol"
)

func TestFullEncryptedHubFlowAndSecurityGuards(t *testing.T) {
	secret := "unit-test-webhook-secret"
	adminTok := "unit-test-admin-token"
	srv := New(Config{WebhookSecret: secret, AdminToken: adminTok})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Unauthenticated access to /api/sessions must fail with 401
	resp, err := http.Get(ts.URL + "/api/sessions")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Checkin without mandatory --allow nodekey must fail with 422
	badReq := protocol.CheckinReq{SessionID: "s-bad", Hostname: "pc1", ConsentGranted: true}
	badEnv, _ := rcrypto.SealJSON(secret, badReq)
	body, _ := json.Marshal(badEnv)
	resp, _ = http.Post(ts.URL+"/api/webhook/checkin", "application/json", bytes.NewReader(body))
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for missing allow key, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3. Valid encrypted checkin with consent=true and valid --allow nodekey
	okReq := protocol.CheckinReq{
		SessionID:          "s-demo-01",
		Hostname:           "client-win11",
		OS:                 "windows",
		Arch:               "amd64",
		Version:            "0.2.0",
		TailcatAddr:        "tc_demo_addr",
		ControllerAllowKey: "nodekey:11112222333344445555666677778888",
		DERPRegion:         "derp.xdove.win",
		ConsentGranted:     true,
	}
	okEnv, _ := rcrypto.SealJSON(secret, okReq)
	body, _ = json.Marshal(okEnv)
	resp, _ = http.Post(ts.URL+"/api/webhook/checkin", "application/json", bytes.NewReader(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 checkin, got %d", resp.StatusCode)
	}
	var outEnv rcrypto.Envelope
	_ = json.NewDecoder(resp.Body).Decode(&outEnv)
	resp.Body.Close()
	var ckResp protocol.CheckinResp
	if err := rcrypto.OpenJSON(secret, outEnv, nil, &ckResp); err != nil || !ckResp.OK {
		t.Fatalf("decrypt checkin resp failed: %v", err)
	}

	// 4. Replay of exact same checkin envelope must fail with 401
	resp, _ = http.Post(ts.URL+"/api/webhook/checkin", "application/json", bytes.NewReader(body))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replay, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 5. Path traversal push-file must be blocked with 400
	doAdmin := func(path string, payload any) *http.Response {
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
		req.Header.Set("X-Admin-Token", adminTok)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := doAdmin("/api/sessions/s-demo-01/push-file", map[string]any{
		"filename":    "../evil.exe",
		"content_b64": base64.StdEncoding.EncodeToString([]byte("x")),
	})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal, got %d", r.StatusCode)
	}
	r.Body.Close()

	// 6. Valid push-file + exec + message + AI action
	r = doAdmin("/api/sessions/s-demo-01/push-file", map[string]any{
		"filename":    "diag.txt",
		"content_b64": base64.StdEncoding.EncodeToString([]byte("hello gscc")),
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 push-file, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAdmin("/api/sessions/s-demo-01/exec", map[string]any{
		"executable": "/bin/echo",
		"args":       []string{"hello", "world"},
		"reason":     "network check",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 exec, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAdmin("/api/sessions/s-demo-01/message", map[string]any{
		"text": "工程師已連線協助中",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 message, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAdmin("/api/ai/action", map[string]any{
		"session_id": "s-demo-01",
		"agent_name": "AJ-AI",
		"action":     "mouse_preview",
		"params":     map[string]any{"x": 100, "y": 200},
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ai action, got %d", r.StatusCode)
	}
	r.Body.Close()

	// 7. Second checkin receives all 4 pending commands
	okEnv2, _ := rcrypto.SealJSON(secret, okReq)
	body2, _ := json.Marshal(okEnv2)
	resp, _ = http.Post(ts.URL+"/api/webhook/checkin", "application/json", bytes.NewReader(body2))
	var outEnv2 rcrypto.Envelope
	_ = json.NewDecoder(resp.Body).Decode(&outEnv2)
	resp.Body.Close()
	var ckResp2 protocol.CheckinResp
	if err := rcrypto.OpenJSON(secret, outEnv2, nil, &ckResp2); err != nil {
		t.Fatal(err)
	}
	if len(ckResp2.PendingCommands) != 4 {
		t.Fatalf("expected 4 pending commands, got %d", len(ckResp2.PendingCommands))
	}

	// 8. Client one-click disconnect prevents subsequent commands
	okReq.Disconnected = true
	discEnv, _ := rcrypto.SealJSON(secret, okReq)
	body3, _ := json.Marshal(discEnv)
	resp, _ = http.Post(ts.URL+"/api/webhook/checkin", "application/json", bytes.NewReader(body3))
	resp.Body.Close()

	r = doAdmin("/api/sessions/s-demo-01/message", map[string]any{"text": "should fail"})
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 after disconnect, got %d", r.StatusCode)
	}
	r.Body.Close()
}
