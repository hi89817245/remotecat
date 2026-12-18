package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	rcrypto "github.com/hi89817245/remotecat/internal/crypto"
	"github.com/hi89817245/remotecat/internal/protocol"
)

//go:embed web/*
var webFS embed.FS

type Config struct {
	WebhookSecret string
	AdminToken    string
	DistDir       string
	LineOA        string
	SupportURL    string
	DERPHost      string
	Version       string
}

type Server struct {
	cfg       Config
	mu        sync.RWMutex
	sessions  map[string]*protocol.Session
	audit     []protocol.AuditEvent
	replay    *rcrypto.ReplayGuard
	startedAt time.Time
	mux       *http.ServeMux
}

func New(cfg Config) *Server {
	if cfg.WebhookSecret == "" {
		cfg.WebhookSecret = "remotecat-dev-webhook-secret"
	}
	if cfg.AdminToken == "" {
		cfg.AdminToken = "remotecat-admin-demo-token"
	}
	if cfg.LineOA == "" {
		cfg.LineOA = "@gscc_support"
	}
	if cfg.SupportURL == "" {
		cfg.SupportURL = "https://hwoo.xdove.win/call/musle"
	}
	if cfg.DERPHost == "" {
		cfg.DERPHost = "derp.xdove.win"
	}
	if cfg.Version == "" {
		cfg.Version = "0.2.0"
	}

	s := &Server{
		cfg:       cfg,
		sessions:  make(map[string]*protocol.Session),
		audit:     make([]protocol.AuditEvent, 0, 256),
		replay:    rcrypto.NewReplayGuard(),
		startedAt: time.Now().UTC(),
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	s.mux.ServeHTTP(w, r)
}

func randID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) addAudit(actor, sessionID, action, detail string, allowed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev := protocol.AuditEvent{
		ID:        randID("aud"),
		Timestamp: time.Now().UTC(),
		Actor:     actor,
		SessionID: sessionID,
		Action:    action,
		Detail:    detail,
		Allowed:   allowed,
	}
	s.audit = append(s.audit, ev)
	if len(s.audit) > 500 {
		s.audit = s.audit[len(s.audit)-500:]
	}
}

func (s *Server) isAdmin(r *http.Request) bool {
	tok := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	if tok == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(auth, "Bearer ") {
			tok = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
	}
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if tok == "" {
		if c, err := r.Cookie("rc_admin_token"); err == nil {
			tok = strings.TrimSpace(c.Value)
		}
	}
	return len(tok) > 0 && subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.AdminToken)) == 1
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !s.isAdmin(r) {
		s.addAudit(r.RemoteAddr, "", "auth_denied", r.Method+" "+r.URL.Path, false)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"error": "admin authentication required (X-Admin-Token or Bearer token)",
		})
		return false
	}
	return true
}

func (s *Server) routes() {
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/api/info", s.handleInfo)
	s.mux.HandleFunc("/api/auth/login", s.handleLogin)
	s.mux.HandleFunc("/api/webhook/checkin", s.handleWebhookCheckin)
	s.mux.HandleFunc("/api/webhook/result", s.handleWebhookResult)
	s.mux.HandleFunc("/api/sessions", s.handleSessions)
	s.mux.HandleFunc("/api/sessions/", s.handleSessionAction)
	s.mux.HandleFunc("/api/ai/action", s.handleAIAction)
	s.mux.HandleFunc("/api/audit", s.handleAudit)
	s.mux.HandleFunc("/api/downloads", s.handleDownloadsList)
	s.mux.HandleFunc("/downloads/", s.handleDownloadFile)
	s.mux.HandleFunc("/", s.handleIndex)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	total := len(s.sessions)
	online := 0
	now := time.Now().UTC()
	for _, sess := range s.sessions {
		if !sess.Disconnected && now.Sub(sess.LastSeen) < 60*time.Second {
			online++
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"service":         "remotecat-hub",
		"version":         s.cfg.Version,
		"license":         "MIT / BSD-3 tailcat (Commercial-Friendly, Decoupled from AGPL)",
		"sessions_total":  total,
		"sessions_online": online,
		"derp_host":       s.cfg.DERPHost,
		"line_oa":         s.cfg.LineOA,
		"uptime_sec":      int(time.Since(s.startedAt).Seconds()),
	})
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"product":       "RemoteCat 遠端貓",
		"version":       s.cfg.Version,
		"line_oa":       s.cfg.LineOA,
		"support_url":   s.cfg.SupportURL,
		"derp_host":     s.cfg.DERPHost,
		"authenticated": s.isAdmin(r),
		"security": map[string]any{
			"tailcat_allow_mandatory": true,
			"webhook_cipher":          "AES-256-GCM + HMAC-SHA256 + Anti-Replay Nonce",
			"uac_bypass":              false,
			"per_exec_user_consent":   true,
			"one_click_disconnect":    true,
		},
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(body.Token)), []byte(s.cfg.AdminToken)) != 1 {
		s.addAudit(r.RemoteAddr, "", "login_failed", "invalid admin token", false)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "無效的管理員金鑰"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "rc_admin_token",
		Value:    s.cfg.AdminToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	s.addAudit("admin", "", "login_ok", "web console authenticated", true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "authenticated": true})
}

func (s *Server) handleWebhookCheckin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}
	var env rcrypto.Envelope
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid envelope"})
		return
	}
	var req protocol.CheckinReq
	if err := rcrypto.OpenJSON(s.cfg.WebhookSecret, env, s.replay, &req); err != nil {
		s.addAudit(r.RemoteAddr, "", "webhook_rejected", err.Error(), false)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if strings.TrimSpace(req.SessionID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "session_id required"})
		return
	}
	if !strings.HasPrefix(strings.TrimSpace(req.ControllerAllowKey), "nodekey:") {
		s.addAudit(req.SessionID, req.SessionID, "tailcat_policy_violation", "missing --allow controller nodekey", false)
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "mandatory --allow controller nodekey required"})
		return
	}

	now := time.Now().UTC()
	var pending []protocol.Command

	s.mu.Lock()
	sess, exists := s.sessions[req.SessionID]
	if !exists {
		sess = &protocol.Session{
			ID:          req.SessionID,
			ConnectedAt: now,
			Files:       []protocol.StagedFile{},
			Messages:    []protocol.UserMessage{},
			Commands:    []protocol.Command{},
		}
		s.sessions[req.SessionID] = sess
	}
	sess.Hostname = req.Hostname
	sess.OS = req.OS
	sess.Arch = req.Arch
	sess.Version = req.Version
	sess.TailcatAddr = req.TailcatAddr
	sess.ControllerAllowKey = req.ControllerAllowKey
	sess.DERPRegion = req.DERPRegion
	sess.ConsentGranted = req.ConsentGranted
	sess.Disconnected = req.Disconnected
	sess.RecordingActive = req.RecordingActive
	sess.MiniWindowURL = req.MiniWindowURL
	sess.LineOA = s.cfg.LineOA
	sess.SupportURL = s.cfg.SupportURL
	sess.LastSeen = now
	sess.Online = !req.Disconnected

	// Deliver pending commands only if user explicitly granted consent and hasn't disconnected.
	if req.ConsentGranted && !req.Disconnected {
		for i := range sess.Commands {
			if sess.Commands[i].Status == protocol.StatusPending {
				pending = append(pending, sess.Commands[i])
			}
		}
	}
	s.mu.Unlock()

	if !exists {
		s.addAudit("agent:"+req.Hostname, req.SessionID, "session_registered", fmt.Sprintf("consent=%v derp=%s allow=%s", req.ConsentGranted, req.DERPRegion, req.ControllerAllowKey[:min(20, len(req.ControllerAllowKey))]), true)
	}
	if req.Disconnected {
		s.addAudit("agent:"+req.Hostname, req.SessionID, "client_one_click_disconnect", "user clicked one-click disconnect", true)
	}

	resp := protocol.CheckinResp{
		OK:              true,
		SessionID:       req.SessionID,
		LineOA:          s.cfg.LineOA,
		SupportURL:      s.cfg.SupportURL,
		PendingCommands: pending,
		ServerTime:      now,
	}
	outEnv, err := rcrypto.SealJSON(s.cfg.WebhookSecret, resp)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "seal failed"})
		return
	}
	writeJSON(w, http.StatusOK, outEnv)
}

func (s *Server) handleWebhookResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}
	var env rcrypto.Envelope
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid envelope"})
		return
	}
	var res protocol.CommandResultReq
	if err := rcrypto.OpenJSON(s.cfg.WebhookSecret, env, s.replay, &res); err != nil {
		s.addAudit(r.RemoteAddr, "", "webhook_result_rejected", err.Error(), false)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[res.SessionID]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "session not found"})
		return
	}
	found := false
	for i := range sess.Commands {
		if sess.Commands[i].ID == res.CommandID {
			sess.Commands[i].Status = res.Status
			sess.Commands[i].Output = res.Output
			sess.Commands[i].ExitCode = res.ExitCode
			sess.Commands[i].Error = res.Error
			sess.Commands[i].UpdatedAt = time.Now().UTC()
			if sess.Commands[i].Type == protocol.CmdPushFile && res.Status == protocol.StatusDone {
				name, _ := sess.Commands[i].Payload["filename"].(string)
				for j := range sess.Files {
					if sess.Files[j].Name == name {
						sess.Files[j].SavedPath = res.SavedPath
					}
				}
			}
			found = true
			break
		}
	}
	sess.LastSeen = time.Now().UTC()
	s.mu.Unlock()

	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "command not found"})
		return
	}
	s.addAudit("agent:"+sess.Hostname, res.SessionID, "command_result", fmt.Sprintf("cmd=%s status=%s exit=%d", res.CommandID, res.Status, res.ExitCode), true)
	outEnv, _ := rcrypto.SealJSON(s.cfg.WebhookSecret, map[string]any{"ok": true, "command_id": res.CommandID})
	writeJSON(w, http.StatusOK, outEnv)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	s.mu.RLock()
	now := time.Now().UTC()
	list := make([]protocol.Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		cp := *sess
		cp.Online = !cp.Disconnected && now.Sub(cp.LastSeen) < 60*time.Second
		list = append(list, cp)
	}
	s.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool {
		return list[i].LastSeen.After(list[j].LastSeen)
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions": list})
}

func (s *Server) handleSessionAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/sessions/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 1 || parts[0] == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing session id"})
		return
	}
	sid := parts[0]
	action := ""
	if len(parts) >= 2 {
		action = parts[1]
	}

	if r.Method == http.MethodGet && action == "" {
		s.mu.RLock()
		sess, ok := s.sessions[sid]
		if !ok {
			s.mu.RUnlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "session not found"})
			return
		}
		cp := *sess
		cp.Online = !cp.Disconnected && time.Since(cp.LastSeen) < 60*time.Second
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": cp})
		return
	}

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}

	switch action {
	case "push-file":
		var body struct {
			Filename   string `json:"filename"`
			ContentB64 string `json:"content_b64"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 10<<20)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if _, err := protocol.SafeJoin("/tmp/rc-check", body.Filename); err != nil {
			s.addAudit("admin", sid, "push_file_blocked", err.Error(), false)
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unsafe filename: " + err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.ContentB64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid base64"})
			return
		}
		sum := sha256.Sum256(raw)
		shaHex := hex.EncodeToString(sum[:])

		cmd := s.enqueueCommand(w, sid, protocol.CmdPushFile, false, map[string]any{
			"filename":    body.Filename,
			"content_b64": body.ContentB64,
			"sha256":      shaHex,
			"size_bytes":  len(raw),
			"auto_run":    false,
		})
		if cmd == nil {
			return
		}
		s.mu.Lock()
		if sess, ok := s.sessions[sid]; ok {
			sess.Files = append(sess.Files, protocol.StagedFile{
				Name:      body.Filename,
				SHA256:    shaHex,
				SizeBytes: len(raw),
				StagedAt:  time.Now().UTC(),
			})
		}
		s.mu.Unlock()
		s.addAudit("admin", sid, "push_file", fmt.Sprintf("file=%s size=%d sha256=%s", body.Filename, len(raw), shaHex[:12]), true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": cmd, "sha256": shaHex})

	case "exec":
		var body struct {
			Executable string   `json:"executable"`
			Args       []string `json:"args"`
			Reason     string   `json:"reason"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if strings.TrimSpace(body.Executable) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "executable is required"})
			return
		}
		cmd := s.enqueueCommand(w, sid, protocol.CmdExec, true, map[string]any{
			"executable": strings.TrimSpace(body.Executable),
			"args":       body.Args,
			"reason":     strings.TrimSpace(body.Reason),
		})
		if cmd == nil {
			return
		}
		s.addAudit("admin", sid, "exec_requested", fmt.Sprintf("exe=%s args=%v (requires client consent)", body.Executable, body.Args), true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": cmd, "requires_client_approval": true})

	case "message":
		var body struct {
			From string `json:"from"`
			Text string `json:"text"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if strings.TrimSpace(body.Text) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "message text required"})
			return
		}
		if body.From == "" {
			body.From = "巨石技術支援（阿傑 AI 協作）"
		}
		cmd := s.enqueueCommand(w, sid, protocol.CmdMessage, false, map[string]any{
			"from": body.From,
			"text": strings.TrimSpace(body.Text),
		})
		if cmd == nil {
			return
		}
		s.mu.Lock()
		if sess, ok := s.sessions[sid]; ok {
			sess.Messages = append(sess.Messages, protocol.UserMessage{
				ID:        cmd.ID,
				From:      body.From,
				Text:      strings.TrimSpace(body.Text),
				Timestamp: time.Now().UTC(),
			})
		}
		s.mu.Unlock()
		s.addAudit("admin", sid, "push_message", body.Text, true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": cmd})

	case "record":
		var body struct {
			Action string `json:"action"` // start | stop
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		ctype := protocol.CmdStartRecord
		reqConsent := true
		if body.Action == "stop" {
			ctype = protocol.CmdStopRecord
			reqConsent = false
		}
		cmd := s.enqueueCommand(w, sid, ctype, reqConsent, map[string]any{"action": body.Action})
		if cmd == nil {
			return
		}
		s.addAudit("admin", sid, "record_"+body.Action, "recording command queued", true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": cmd})

	case "disconnect":
		cmd := s.enqueueCommand(w, sid, protocol.CmdDisconnect, false, map[string]any{"reason": "operator_disconnect"})
		if cmd == nil {
			return
		}
		s.mu.Lock()
		if sess, ok := s.sessions[sid]; ok {
			sess.Disconnected = true
			sess.Online = false
		}
		s.mu.Unlock()
		s.addAudit("admin", sid, "operator_disconnect", "session terminated by operator", true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "command": cmd})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown session action"})
	}
}

func (s *Server) enqueueCommand(w http.ResponseWriter, sid string, ctype protocol.CommandType, requiresConsent bool, payload map[string]any) *protocol.Command {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sid]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "session not found"})
		return nil
	}
	if sess.Disconnected && ctype != protocol.CmdDisconnect {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "session already disconnected by client"})
		return nil
	}
	if !sess.ConsentGranted && ctype != protocol.CmdDisconnect {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "client has not granted explicit consent"})
		return nil
	}
	now := time.Now().UTC()
	cmd := protocol.Command{
		ID:              randID("cmd"),
		SessionID:       sid,
		Type:            ctype,
		RequiresConsent: requiresConsent,
		Payload:         payload,
		Status:          protocol.StatusPending,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	sess.Commands = append(sess.Commands, cmd)
	return &cmd
}

func (s *Server) handleAIAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}
	var body struct {
		SessionID string         `json:"session_id"`
		AgentName string         `json:"agent_name"`
		Action    string         `json:"action"` // screenshot | mouse_preview | type_preview | status
		Params    map[string]any `json:"params"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	if body.AgentName == "" {
		body.AgentName = "AJ-AI"
	}
	var ctype protocol.CommandType
	switch body.Action {
	case "screenshot":
		ctype = protocol.CmdAIScreenshot
	case "mouse_preview":
		ctype = protocol.CmdAIMousePrev
	case "type_preview":
		ctype = protocol.CmdAITypePrev
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "supported actions: screenshot, mouse_preview, type_preview"})
		return
	}
	payload := map[string]any{
		"agent_name": body.AgentName,
		"action":     body.Action,
		"params":     body.Params,
		"note":       "Preview-only / consent-gated; zero OS input injection without user approval",
	}
	cmd := s.enqueueCommand(w, body.SessionID, ctype, true, payload)
	if cmd == nil {
		return
	}
	s.addAudit("ai:"+body.AgentName, body.SessionID, "ai_"+body.Action, fmt.Sprintf("params=%v", body.Params), true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"command": cmd,
		"guard":   "All AI desktop actions are audited and consent-gated; preview only.",
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	s.mu.RLock()
	events := make([]protocol.AuditEvent, len(s.audit))
	copy(events, s.audit)
	s.mu.RUnlock()
	// newest first
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": events})
}

func (s *Server) handleDownloadsList(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Name      string `json:"name"`
		SizeBytes int64  `json:"size_bytes"`
		URL       string `json:"url"`
		Desc      string `json:"desc"`
	}
	descs := map[string]string{
		"remotecat-agent-windows-amd64.exe":       "Windows 用戶端（標準 asInvoker，零 UAC 跳窗）",
		"remotecat-agent-windows-amd64-admin.exe": "Windows 維護版（標準 requireAdministrator UAC 提示，絕無繞過）",
		"remotecat-agent-linux-amd64":             "Linux x64 單一可執行檔",
		"remotecat-0.2.0.zip":                     "Windows Defender 官方送審標準壓縮包（含 Manifest 與行為說明）",
		"wd_submission_report.json":               "Windows Defender 送審雜湊與行為透明報告 JSON",
		"SHA256SUMS.txt":                          "所有發行檔 SHA-256 校驗清單",
	}
	items := []item{}
	if s.cfg.DistDir != "" {
		if entries, err := os.ReadDir(s.cfg.DistDir); err == nil {
			for _, e := range entries {
				if e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Name() == "remotecat-server" {
					continue
				}
				info, err := e.Info()
				if err != nil {
					continue
				}
				items = append(items, item{
					Name:      e.Name(),
					SizeBytes: info.Size(),
					URL:       "/downloads/" + e.Name(),
					Desc:      descs[e.Name()],
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "files": items})
}

func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	if s.cfg.DistDir == "" {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/downloads/")
	if name == "remotecat-server" {
		http.NotFound(w, r)
		return
	}
	target, err := protocol.SafeJoin(s.cfg.DistDir, name)
	if err != nil {
		http.Error(w, "invalid filename", http.StatusBadRequest)
		return
	}
	if _, err := os.Stat(target); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(target)))
	http.ServeFile(w, r, target)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(webFS, "web/index.html")
	if err != nil {
		http.Error(w, "ui missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
