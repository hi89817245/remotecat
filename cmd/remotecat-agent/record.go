package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"time"
)

type recordingSession struct {
	path    string
	input   io.WriteCloser
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error // read only after done closes
	screen  bool
}

var recordingID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

func startRecording(stageDir, sessionID string) (*recordingSession, error) {
	if !recordingID.MatchString(sessionID) {
		return nil, fmt.Errorf("invalid recording session ID")
	}
	bin, err := exec.LookPath("/usr/bin/ffmpeg")
	if err != nil || runtime.GOOS == "windows" {
		bin, err = exec.LookPath("ffmpeg")
		if err != nil {
			return nil, fmt.Errorf("find FFmpeg: %w", err)
		}
	}
	f, err := os.CreateTemp(stageDir, "rec-"+sessionID+"-"+time.Now().UTC().Format("20060102T150405")+"-*.mp4")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	args := []string{"-hide_banner", "-loglevel", "error", "-y"}
	display := os.Getenv("DISPLAY")
	screen := runtime.GOOS == "linux" && display != "" && os.Getenv("REMOTECAT_FFMPEG_X11") == "1"
	if screen {
		args = append(args, "-f", "x11grab", "-framerate", "10", "-i", display)
	} else {
		args = append(args, "-re", "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=10")
	}
	args = append(args, "-t", "30", "-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2", "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-movflags", "+faststart", path)
	cmd := exec.Command(bin, args...)
	input, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		if input != nil {
			_ = input.Close()
		}
		_ = os.Remove(path)
		return nil, fmt.Errorf("start FFmpeg: %w", err)
	}
	r := &recordingSession{path: path, input: input, cmd: cmd, done: make(chan struct{}), screen: screen}
	go func() {
		r.waitErr = cmd.Wait()
		close(r.done)
	}()
	return r, nil
}

func (r *recordingSession) active() bool {
	if r == nil {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

// stopRecording is called once by the owner, after detaching the recorder.
func (r *recordingSession) stopRecording() (savedPath, shaHex string, sizeBytes int64, err error) {
	defer func() {
		if err != nil {
			_ = os.Remove(r.path)
		}
	}()
	if r.active() {
		_, _ = io.WriteString(r.input, "q\n")
		_ = r.input.Close()
		timer := time.NewTimer(4 * time.Second)
		defer timer.Stop()
		select {
		case <-r.done:
		case <-timer.C:
			_ = r.cmd.Process.Kill()
			<-r.done
			return "", "", 0, fmt.Errorf("FFmpeg did not finalize within 4 seconds")
		}
	}
	if r.waitErr != nil {
		return "", "", 0, fmt.Errorf("FFmpeg failed: %w", r.waitErr)
	}
	f, err := os.Open(r.path)
	if err != nil {
		return "", "", 0, err
	}
	defer f.Close()
	var header [8]byte
	if _, err := io.ReadFull(f, header[:]); err != nil || string(header[4:]) != "ftyp" {
		return "", "", 0, fmt.Errorf("FFmpeg did not produce an MP4 header")
	}
	h := sha256.New()
	_, _ = h.Write(header[:])
	n, err := io.Copy(h, f)
	if err != nil {
		return "", "", 0, err
	}
	return r.path, hex.EncodeToString(h.Sum(nil)), n + int64(len(header)), nil
}
