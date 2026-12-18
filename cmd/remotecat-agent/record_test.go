package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestFFmpegRecording(t *testing.T) {
	t.Setenv("REMOTECAT_FFMPEG_X11", "0")
	verifyRecording(t, false)
}

func TestFFmpegX11Recording(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("REMOTECAT_TEST_X11") != "1" || os.Getenv("DISPLAY") == "" {
		t.Skip("requires explicit opt-in on an isolated X11 display")
	}
	t.Setenv("REMOTECAT_FFMPEG_X11", "1")
	verifyRecording(t, true)
}

func verifyRecording(t *testing.T, screen bool) {
	t.Helper()
	dir := t.TempDir()
	r, err := startRecording(dir, "test-session")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	path, sha, size, err := r.stopRecording()
	if err != nil {
		t.Fatal(err)
	}
	if r.screen != screen {
		t.Fatal("unexpected FFmpeg source")
	}
	if filepath.Dir(path) != dir || filepath.Ext(path) != ".mp4" || size <= 1000 || len(sha) != 64 {
		t.Fatalf("unexpected evidence: %q size=%d sha=%q", path, size, sha)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(data)) != size || len(data) < 8 || string(data[4:8]) != "ftyp" || fmt.Sprintf("%x", sha256.Sum256(data)) != sha {
		t.Fatal("MP4 header, size or SHA-256 mismatch")
	}
	t.Logf("verified real FFmpeg MP4: size=%d sha256=%s", size, sha)
}

func TestRecordingRejectsUnsafeSessionID(t *testing.T) {
	if _, err := startRecording(t.TempDir(), "../outside"); err == nil {
		t.Fatal("expected invalid session ID error")
	}
}
