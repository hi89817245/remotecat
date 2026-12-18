package protocol

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
)

type CommandType string

const (
	CmdPushFile     CommandType = "push_file"
	CmdExec         CommandType = "exec_cmd"
	CmdMessage      CommandType = "message"
	CmdStartRecord  CommandType = "start_record"
	CmdStopRecord   CommandType = "stop_record"
	CmdDisconnect   CommandType = "disconnect"
	CmdAIMousePrev  CommandType = "ai_mouse_preview"
	CmdAITypePrev   CommandType = "ai_type_preview"
	CmdAIScreenshot CommandType = "ai_screenshot"
)

type CommandStatus string

const (
	StatusPending         CommandStatus = "pending"
	StatusAwaitingConsent CommandStatus = "awaiting_consent"
	StatusApproved        CommandStatus = "approved"
	StatusRejected        CommandStatus = "rejected"
	StatusDone            CommandStatus = "done"
	StatusError           CommandStatus = "error"
)

type Command struct {
	ID              string         `json:"id"`
	SessionID       string         `json:"session_id"`
	Type            CommandType    `json:"type"`
	RequiresConsent bool           `json:"requires_consent"`
	Payload         map[string]any `json:"payload"`
	Status          CommandStatus  `json:"status"`
	Output          string         `json:"output,omitempty"`
	ExitCode        int            `json:"exit_code"`
	Error           string         `json:"error,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type StagedFile struct {
	Name      string    `json:"name"`
	SHA256    string    `json:"sha256"`
	SizeBytes int       `json:"size_bytes"`
	SavedPath string    `json:"saved_path,omitempty"`
	StagedAt  time.Time `json:"staged_at"`
}

type UserMessage struct {
	ID        string    `json:"id"`
	From      string    `json:"from"`
	Text      string    `json:"text"`
	Timestamp time.Time `json:"timestamp"`
}

type Session struct {
	ID                 string        `json:"id"`
	Hostname           string        `json:"hostname"`
	OS                 string        `json:"os"`
	Arch               string        `json:"arch"`
	Version            string        `json:"version"`
	TailcatAddr        string        `json:"tailcat_addr"`
	ControllerAllowKey string        `json:"controller_allow_key"`
	DERPRegion         string        `json:"derp_region"`
	ConsentGranted     bool          `json:"consent_granted"`
	Disconnected       bool          `json:"disconnected"`
	RecordingActive    bool          `json:"recording_active"`
	MiniWindowURL      string        `json:"mini_window_url,omitempty"`
	LineOA             string        `json:"line_oa"`
	SupportURL         string        `json:"support_url"`
	Online             bool          `json:"online"`
	ConnectedAt        time.Time     `json:"connected_at"`
	LastSeen           time.Time     `json:"last_seen"`
	Files              []StagedFile  `json:"files"`
	Messages           []UserMessage `json:"messages"`
	Commands           []Command     `json:"commands"`
}

type CheckinReq struct {
	SessionID          string `json:"session_id"`
	Hostname           string `json:"hostname"`
	OS                 string `json:"os"`
	Arch               string `json:"arch"`
	Version            string `json:"version"`
	TailcatAddr        string `json:"tailcat_addr"`
	ControllerAllowKey string `json:"controller_allow_key"`
	DERPRegion         string `json:"derp_region"`
	ConsentGranted     bool   `json:"consent_granted"`
	Disconnected       bool   `json:"disconnected"`
	RecordingActive    bool   `json:"recording_active"`
	MiniWindowURL      string `json:"mini_window_url,omitempty"`
}

type CheckinResp struct {
	OK              bool      `json:"ok"`
	SessionID       string    `json:"session_id"`
	LineOA          string    `json:"line_oa"`
	SupportURL      string    `json:"support_url"`
	PendingCommands []Command `json:"pending_commands"`
	ServerTime      time.Time `json:"server_time"`
}

type CommandResultReq struct {
	SessionID string        `json:"session_id"`
	CommandID string        `json:"command_id"`
	Status    CommandStatus `json:"status"`
	Output    string        `json:"output"`
	ExitCode  int           `json:"exit_code"`
	Error     string        `json:"error,omitempty"`
	SavedPath string        `json:"saved_path,omitempty"`
	SHA256    string        `json:"sha256,omitempty"`
}

type AuditEvent struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Actor     string    `json:"actor"`
	SessionID string    `json:"session_id,omitempty"`
	Action    string    `json:"action"`
	Detail    string    `json:"detail"`
	Allowed   bool      `json:"allowed"`
}

// SafeJoin prevents path traversal when staging remote files under baseDir.
func SafeJoin(baseDir, relName string) (string, error) {
	if strings.TrimSpace(relName) == "" {
		return "", errors.New("empty filename")
	}
	if strings.ContainsAny(relName, "\x00\\") {
		return "", errors.New("invalid characters in filename")
	}
	if filepath.IsAbs(relName) || strings.HasPrefix(relName, "/") {
		return "", errors.New("absolute paths are forbidden")
	}
	clean := filepath.Clean(relName)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || strings.Contains(clean, string(filepath.Separator)) {
		return "", errors.New("path traversal or nested directories are forbidden")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absBase, clean)
	if !strings.HasPrefix(target, absBase+string(filepath.Separator)) {
		return "", errors.New("resolved path escapes staging directory")
	}
	return target, nil
}
