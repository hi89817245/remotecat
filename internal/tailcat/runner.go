package tailcat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ServeConfig controls how the official tailcat executable is launched.
type ServeConfig struct {
	BinPath            string // e.g. "tailcat" or "/home/hi/.local/bin/tailcat"
	KeyPath            string // optional saved key path or "new"
	ControllerAllowKey string // REQUIRED: nodekey:...
	DERPRegion         string // optional custom DERP hostname e.g. "derp.xdove.win"
	DERPMapURL         string // optional custom derpmap.json URL
	ServeTarget        string // default "all"
}

// Validate enforces mandatory --allow controller pubkey whitelist before any execution.
func (c ServeConfig) Validate() error {
	key := strings.TrimSpace(c.ControllerAllowKey)
	if key == "" {
		return errors.New("tailcat security error: --allow controller nodekey is mandatory")
	}
	if !strings.HasPrefix(key, "nodekey:") || len(key) < 16 {
		return fmt.Errorf("tailcat security error: invalid controller nodekey %q (must start with nodekey:)", key)
	}
	return nil
}

// BuildServeArgs builds the argv for `tailcat --json ... serve <target> --allow <nodekey>`.
func (c ServeConfig) BuildServeArgs() ([]string, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	target := strings.TrimSpace(c.ServeTarget)
	if target == "" {
		target = "all"
	}
	args := []string{"--json"}
	if strings.TrimSpace(c.DERPMapURL) != "" {
		args = append(args, "--derpmap-url="+strings.TrimSpace(c.DERPMapURL))
	}
	if strings.TrimSpace(c.KeyPath) != "" {
		args = append(args, "--key="+strings.TrimSpace(c.KeyPath))
	}
	// tailcat v0.8.0 requires serve flags (--allow, --log) BEFORE positional target ("all").
	args = append(args, "serve", "--allow="+strings.TrimSpace(c.ControllerAllowKey), "--log", target)
	return args, nil
}

// BuildGenKeyArgs builds argv for generating a server key optionally pinned to a self-hosted DERP.
func BuildGenKeyArgs(keyPath, derpRegion string, clientOnly bool) []string {
	args := []string{"genkey", "--key=" + keyPath, "--force"}
	if clientOnly {
		args = append(args, "--client")
	} else if strings.TrimSpace(derpRegion) != "" {
		args = append(args, "--region="+strings.TrimSpace(derpRegion))
	}
	return args
}

// GenKey runs `tailcat genkey` and returns the generated address (or nodekey for --client).
func GenKey(ctx context.Context, binPath, keyPath, derpRegion string, clientOnly bool) (string, error) {
	if binPath == "" {
		binPath = "tailcat"
	}
	args := BuildGenKeyArgs(keyPath, derpRegion, clientOnly)
	cmd := exec.CommandContext(ctx, binPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("tailcat genkey failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) == 0 {
		return "", errors.New("tailcat genkey produced empty output")
	}
	return strings.TrimSpace(lines[len(lines)-1]), nil
}

// Process represents a running `tailcat serve` child process.
type Process struct {
	ListenAddr string
	Cmd        *exec.Cmd
	cancel     context.CancelFunc
}

// Stop terminates the tailcat child process immediately (used by One-Click Disconnect).
func (p *Process) Stop() {
	if p == nil {
		return
	}
	if p.cancel != nil {
		p.cancel()
	}
	if p.Cmd != nil && p.Cmd.Process != nil {
		_ = p.Cmd.Process.Kill()
	}
}

// StartServe launches `tailcat serve` with mandatory --allow and parses its JSON listenAddr.
func StartServe(parent context.Context, cfg ServeConfig) (*Process, error) {
	args, err := cfg.BuildServeArgs()
	if err != nil {
		return nil, err
	}
	bin := cfg.BinPath
	if bin == "" {
		bin = "tailcat"
	}
	ctx, cancel := context.WithCancel(parent)
	cmd := exec.CommandContext(ctx, bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start tailcat failed: %w", err)
	}

	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "{") {
				var obj struct {
					ListenAddr string `json:"listenAddr"`
				}
				if json.Unmarshal([]byte(line), &obj) == nil && obj.ListenAddr != "" {
					addrCh <- obj.ListenAddr
					return
				}
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		} else {
			errCh <- fmt.Errorf("tailcat exited before printing listenAddr: %s", strings.TrimSpace(stderr.String()))
		}
	}()

	select {
	case addr := <-addrCh:
		return &Process{ListenAddr: addr, Cmd: cmd, cancel: cancel}, nil
	case err := <-errCh:
		cancel()
		_ = cmd.Wait()
		return nil, err
	case <-time.After(15 * time.Second):
		cancel()
		_ = cmd.Wait()
		return nil, errors.New("timed out waiting for tailcat listenAddr")
	}
}
