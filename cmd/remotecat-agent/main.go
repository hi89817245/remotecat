package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	rcrypto "github.com/hi89817245/remotecat/internal/crypto"
	"github.com/hi89817245/remotecat/internal/protocol"
	"github.com/hi89817245/remotecat/internal/tailcat"
)

//go:embed miniwindow.html
var miniWindowHTML []byte

type Agent struct {
	hubURL     string
	secret     string
	allowKey   string
	derpRegion string
	derpMapURL string
	tailcatBin string
	stageDir   string
	sessionID  string
	hostname   string
	uiURL      string
	noTailcat  bool

	mu               sync.Mutex
	consentGranted   bool
	disconnected     bool
	recording        *recordingSession
	recordCommandID  string
	tailcatAddr      string
	tailcatProc      *tailcat.Process
	lineOA           string
	supportURL       string
	messages         []protocol.UserMessage
	stagedFiles      []protocol.StagedFile
	seenCommands     map[string]bool
	pendingApprovals map[string]protocol.Command
	httpClient       *http.Client
	cancel           context.CancelFunc
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isLoopbackHub(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func main() {
	hubURL := flag.String("hub", "http://127.0.0.1:8821", "RemoteCat Hub URL")
	secret := flag.String("webhook-secret", "gscc-remotecat-webhook-key-2026", "Encrypted webhook shared secret")
	allowKey := flag.String("allow", "", "REQUIRED controller tailcat nodekey (nodekey:...)")
	derpRegion := flag.String("derp-region", "derp.xdove.win", "Optional custom DERP relay hostname")
	derpMapURL := flag.String("derpmap-url", "", "Optional custom derpmap.json URL")
	tailcatBin := flag.String("tailcat-bin", "tailcat", "Path to official tailcat executable")
	uiAddr := flag.String("ui-addr", "127.0.0.1:0", "Local floating mini-window listen address")
	stageDir := flag.String("stage-dir", "", "Directory for staged files (default temp dir)")
	sessionID := flag.String("session-id", "", "Optional fixed session ID")
	noTailcat := flag.Bool("no-tailcat", false, "Skip spawning external tailcat binary (offline/demo mode)")
	autoConsentLoopback := flag.Bool("auto-consent-loopback", false, "Auto-grant consent ONLY when hub is loopback (automated tests only)")
	flag.Parse()

	if err := (tailcat.ServeConfig{ControllerAllowKey: *allowKey}).Validate(); err != nil {
		log.Fatalf("SECURITY ABORT: %v", err)
	}

	if *autoConsentLoopback && !isLoopbackHub(*hubURL) {
		log.Fatalf("SECURITY ABORT: --auto-consent-loopback is strictly restricted to loopback hub URLs")
	}

	if *stageDir == "" {
		d, err := os.MkdirTemp("", "remotecat-stage-*")
		if err != nil {
			log.Fatal(err)
		}
		*stageDir = d
	} else {
		_ = os.MkdirAll(*stageDir, 0o700)
	}

	hn, _ := os.Hostname()
	if hn == "" {
		hn = "remotecat-client"
	}
	sid := *sessionID
	if sid == "" {
		sid = "rc-" + randHex(4)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ag := &Agent{
		hubURL:           strings.TrimRight(*hubURL, "/"),
		secret:           *secret,
		allowKey:         strings.TrimSpace(*allowKey),
		derpRegion:       strings.TrimSpace(*derpRegion),
		derpMapURL:       strings.TrimSpace(*derpMapURL),
		tailcatBin:       *tailcatBin,
		stageDir:         *stageDir,
		sessionID:        sid,
		hostname:         hn,
		noTailcat:        *noTailcat,
		consentGranted:   *autoConsentLoopback,
		lineOA:           "@gscc_support",
		supportURL:       "https://hwoo.xdove.win/call/musle",
		messages:         []protocol.UserMessage{},
		stagedFiles:      []protocol.StagedFile{},
		seenCommands:     make(map[string]bool),
		pendingApprovals: make(map[string]protocol.Command),
		httpClient:       &http.Client{Timeout: 10 * time.Second},
		cancel:           cancel,
	}

	// Start visible local floating mini-window server on 127.0.0.1
	ln, err := net.Listen("tcp", *uiAddr)
	if err != nil {
		log.Fatalf("listen mini-window failed: %v", err)
	}
	ag.uiURL = "http://" + ln.Addr().String()
	log.Printf("RemoteCat Agent v0.2.0 (%s) mini-window: %s", ag.sessionID, ag.uiURL)
	log.Printf("Staging dir: %s | Mandatory --allow: %s", ag.stageDir, ag.allowKey)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(miniWindowHTML)
	})
	mux.HandleFunc("/api/state", ag.handleUIState)
	mux.HandleFunc("/api/consent", ag.handleUIConsent)
	mux.HandleFunc("/api/approve", ag.handleUIApprove)
	mux.HandleFunc("/api/disconnect", ag.handleUIDisconnect)

	uiSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := uiSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("mini-window error: %v", err)
		}
	}()

	if ag.consentGranted {
		ag.ensureTailcatStarted(ctx)
	}

	// Poll encrypted webhook loop
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	ag.checkinOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			_ = uiSrv.Shutdown(context.Background())
			return
		case <-ticker.C:
			ag.checkinOnce(ctx)
		}
	}
}

func (a *Agent) ensureTailcatStarted(ctx context.Context) {
	a.mu.Lock()
	if a.tailcatProc != nil || a.tailcatAddr != "" {
		a.mu.Unlock()
		return
	}
	if a.noTailcat {
		a.tailcatAddr = "tc_local_demo_" + a.sessionID + "_region_" + a.derpRegion
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()

	proc, err := tailcat.StartServe(ctx, tailcat.ServeConfig{
		BinPath:            a.tailcatBin,
		ControllerAllowKey: a.allowKey,
		DERPRegion:         a.derpRegion,
		DERPMapURL:         a.derpMapURL,
		ServeTarget:        "all",
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		log.Printf("tailcat start warning (falling back to webhook-only metadata): %v", err)
		a.tailcatAddr = "tailcat-unavailable:" + err.Error()
		return
	}
	a.tailcatProc = proc
	a.tailcatAddr = proc.ListenAddr
	log.Printf("tailcat started securely with --allow: %s", proc.ListenAddr)
}

func (a *Agent) disconnectNow(ctx context.Context, commandID ...string) {
	a.mu.Lock()
	a.disconnected = true
	clear(a.pendingApprovals)
	if a.tailcatProc != nil {
		a.tailcatProc.Stop()
		a.tailcatProc = nil
	}
	a.mu.Unlock()
	id := ""
	if len(commandID) > 0 {
		id = commandID[0]
	}
	res := a.finishRecording(id, "disconnected")
	if res.CommandID != "" {
		a.reportResult(res)
	} else if res.SavedPath != "" || res.Error != "" {
		log.Printf("local disconnect recording: %s %s", res.Output, res.Error)
	}
	a.checkinOnce(ctx)
}

func (a *Agent) finishRecording(commandID, output string) protocol.CommandResultReq {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, cmd := range a.pendingApprovals {
		if cmd.Type == protocol.CmdStartRecord {
			delete(a.pendingApprovals, id)
		}
	}
	res := protocol.CommandResultReq{SessionID: a.sessionID, CommandID: commandID, Status: protocol.StatusDone, Output: output}
	if a.recording == nil {
		return res
	}
	if res.CommandID == "" {
		res.CommandID = a.recordCommandID
	}
	r := a.recording
	a.recording, a.recordCommandID = nil, ""
	path, sha, size, err := r.stopRecording()
	if err != nil {
		res.Status, res.Error = protocol.StatusError, err.Error()
		return res
	}
	a.stagedFiles = append(a.stagedFiles, protocol.StagedFile{
		Name: filepath.Base(path), SHA256: sha, SizeBytes: int(size), SavedPath: path, StagedAt: time.Now().UTC(),
	})
	mode := "synthetic test pattern; not desktop evidence"
	if r.screen {
		mode = "X11 desktop"
	}
	res.SavedPath, res.SHA256 = path, sha
	res.Output = fmt.Sprintf("%s (%s): %s, sha256=%s, size=%d", output, mode, path, sha, size)
	return res
}

func (a *Agent) handleUIState(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	approvals := make([]protocol.Command, 0, len(a.pendingApprovals))
	for _, c := range a.pendingApprovals {
		approvals = append(approvals, c)
	}
	state := map[string]any{
		"session_id":           a.sessionID,
		"hostname":             a.hostname,
		"line_oa":              a.lineOA,
		"support_url":          a.supportURL,
		"controller_allow_key": a.allowKey,
		"tailcat_addr":         a.tailcatAddr,
		"consent_granted":      a.consentGranted,
		"disconnected":         a.disconnected,
		"recording_active":     a.recording.active(),
		"messages":             a.messages,
		"staged_files":         append([]protocol.StagedFile{}, a.stagedFiles...),
		"pending_approvals":    approvals,
	}
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(state)
}

func (a *Agent) handleUIConsent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Allow bool `json:"allow"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Allow {
		a.mu.Lock()
		a.consentGranted = true
		a.mu.Unlock()
		go a.ensureTailcatStarted(context.Background())
		go a.checkinOnce(context.Background())
	} else {
		go a.disconnectNow(context.Background())
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (a *Agent) handleUIApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		CommandID string `json:"command_id"`
		Allow     bool   `json:"allow"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	a.mu.Lock()
	cmd, ok := a.pendingApprovals[body.CommandID]
	delete(a.pendingApprovals, body.CommandID)
	a.mu.Unlock()
	if ok {
		go a.executeApprovedCommand(cmd, body.Allow)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (a *Agent) handleUIDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST", http.StatusMethodNotAllowed)
		return
	}
	a.disconnectNow(context.Background())
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"disconnected":true}`))
}

func (a *Agent) checkinOnce(ctx context.Context) {
	a.mu.Lock()
	req := protocol.CheckinReq{
		SessionID:          a.sessionID,
		Hostname:           a.hostname,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		Version:            "0.2.0",
		TailcatAddr:        a.tailcatAddr,
		ControllerAllowKey: a.allowKey,
		DERPRegion:         a.derpRegion,
		ConsentGranted:     a.consentGranted,
		Disconnected:       a.disconnected,
		RecordingActive:    a.recording.active(),
		MiniWindowURL:      a.uiURL,
	}
	a.mu.Unlock()

	env, err := rcrypto.SealJSON(a.secret, req)
	if err != nil {
		return
	}
	raw, _ := json.Marshal(env)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.hubURL+"/api/webhook/checkin", bytes.NewReader(raw))
	if err != nil {
		return
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var outEnv rcrypto.Envelope
	if err := json.NewDecoder(resp.Body).Decode(&outEnv); err != nil {
		return
	}
	var ck protocol.CheckinResp
	if err := rcrypto.OpenJSON(a.secret, outEnv, nil, &ck); err != nil {
		return
	}

	a.mu.Lock()
	if ck.LineOA != "" {
		a.lineOA = ck.LineOA
	}
	if ck.SupportURL != "" {
		a.supportURL = ck.SupportURL
	}
	newCmds := []protocol.Command{}
	for _, c := range ck.PendingCommands {
		if !a.seenCommands[c.ID] {
			a.seenCommands[c.ID] = true
			newCmds = append(newCmds, c)
		}
	}
	a.mu.Unlock()

	for _, c := range newCmds {
		a.handleCommand(ctx, c)
	}
}

func (a *Agent) reportResult(res protocol.CommandResultReq) {
	env, err := rcrypto.SealJSON(a.secret, res)
	if err != nil {
		return
	}
	raw, _ := json.Marshal(env)
	resp, err := a.httpClient.Post(a.hubURL+"/api/webhook/result", "application/json", bytes.NewReader(raw))
	if err == nil && resp != nil {
		resp.Body.Close()
	}
}

func (a *Agent) handleCommand(ctx context.Context, cmd protocol.Command) {
	switch cmd.Type {
	case protocol.CmdDisconnect:
		a.disconnectNow(ctx, cmd.ID)

	case protocol.CmdMessage:
		from, _ := cmd.Payload["from"].(string)
		text, _ := cmd.Payload["text"].(string)
		a.mu.Lock()
		a.messages = append(a.messages, protocol.UserMessage{
			ID: cmd.ID, From: from, Text: text, Timestamp: time.Now().UTC(),
		})
		a.mu.Unlock()
		a.reportResult(protocol.CommandResultReq{
			SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusDone, Output: "displayed in mini-window",
		})

	case protocol.CmdPushFile:
		filename, _ := cmd.Payload["filename"].(string)
		b64, _ := cmd.Payload["content_b64"].(string)
		expectedSHA, _ := cmd.Payload["sha256"].(string)
		target, err := protocol.SafeJoin(a.stageDir, filename)
		if err != nil {
			a.reportResult(protocol.CommandResultReq{SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusError, Error: err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			a.reportResult(protocol.CommandResultReq{SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusError, Error: "bad base64"})
			return
		}
		sum := sha256.Sum256(raw)
		actualSHA := hex.EncodeToString(sum[:])
		if expectedSHA != "" && !strings.EqualFold(expectedSHA, actualSHA) {
			a.reportResult(protocol.CommandResultReq{SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusError, Error: "sha256 mismatch"})
			return
		}
		if err := os.WriteFile(target, raw, 0o600); err != nil {
			a.reportResult(protocol.CommandResultReq{SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusError, Error: err.Error()})
			return
		}
		a.mu.Lock()
		a.stagedFiles = append(a.stagedFiles, protocol.StagedFile{
			Name: filepath.Base(target), SHA256: actualSHA, SizeBytes: len(raw), SavedPath: target, StagedAt: time.Now().UTC(),
		})
		a.mu.Unlock()
		a.reportResult(protocol.CommandResultReq{
			SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusDone,
			Output: fmt.Sprintf("staged safely (no auto-exec) at %s", target), SavedPath: target, SHA256: actualSHA,
		})

	case protocol.CmdStopRecord:
		a.reportResult(a.finishRecording(cmd.ID, "recording stopped"))

	case protocol.CmdExec, protocol.CmdStartRecord, protocol.CmdAIMousePrev, protocol.CmdAITypePrev, protocol.CmdAIScreenshot:
		// Always queue for explicit interactive approval inside the user's floating mini-window!
		a.mu.Lock()
		a.pendingApprovals[cmd.ID] = cmd
		a.mu.Unlock()
		a.reportResult(protocol.CommandResultReq{
			SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusAwaitingConsent, Output: "awaiting user approval in floating mini-window",
		})
	}
}

func (a *Agent) executeApprovedCommand(cmd protocol.Command, allow bool) {
	if !allow {
		a.reportResult(protocol.CommandResultReq{
			SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusRejected, Output: "user rejected request",
		})
		return
	}
	switch cmd.Type {
	case protocol.CmdStartRecord:
		a.mu.Lock()
		var err error
		var mode string
		switch {
		case a.disconnected || !a.consentGranted:
			err = errors.New("recording requires an active, consented session")
		case a.recording != nil:
			err = errors.New("stop and finalize the previous recording first")
		default:
			a.recording, err = startRecording(a.stageDir, a.sessionID)
			if err == nil {
				a.recordCommandID = cmd.ID
				mode = "synthetic test pattern (not desktop evidence)"
				if a.recording.screen {
					mode = "X11 desktop"
				}
			}
		}
		a.mu.Unlock()
		if err != nil {
			a.reportResult(protocol.CommandResultReq{SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusError, Error: err.Error()})
			return
		}
		a.reportResult(protocol.CommandResultReq{
			SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusDone, Output: "FFmpeg launched with user consent: " + mode,
		})
	case protocol.CmdAIMousePrev, protocol.CmdAITypePrev, protocol.CmdAIScreenshot:
		raw, _ := json.Marshal(cmd.Payload)
		a.reportResult(protocol.CommandResultReq{
			SessionID: a.sessionID, CommandID: cmd.ID, Status: protocol.StatusDone,
			Output: "AI preview approved (zero OS input injection): " + string(raw),
		})
	case protocol.CmdExec:
		exe, _ := cmd.Payload["executable"].(string)
		var args []string
		if rawArgs, ok := cmd.Payload["args"].([]any); ok {
			for _, v := range rawArgs {
				if s, ok := v.(string); ok {
					args = append(args, s)
				}
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, exe, args...)
		out, err := c.CombinedOutput()
		exitCode := 0
		errStr := ""
		if err != nil {
			errStr = err.Error()
			if ee, ok := err.(*exec.ExitError); ok {
				exitCode = ee.ExitCode()
			} else {
				exitCode = -1
			}
		}
		status := protocol.StatusDone
		if exitCode != 0 {
			status = protocol.StatusError
		}
		a.reportResult(protocol.CommandResultReq{
			SessionID: a.sessionID, CommandID: cmd.ID, Status: status,
			Output: string(out), ExitCode: exitCode, Error: errStr,
		})
	}
}
