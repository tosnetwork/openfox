package tosmessenger

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// checkBuiltinProfile binds the runtime socket and carrier selection to the
// private operator profile. The daemon validates the rest when it starts.
// Reading the profile never follows its key paths or starts a daemon.
func checkBuiltinProfile(path, socket string) error {
	refused := errors.New(
		"Messenger requires a private daemon_config_file for this runtime socket with transport agent-packet-relay and carrier builtin",
	)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return refused
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0o600 || before.Size() <= 0 ||
		before.Size() > 1<<20 {
		return refused
	}
	f, err := os.Open(path)
	if err != nil {
		return refused
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return refused
	}
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return refused
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(opened, after) || after.Size() != int64(len(raw)) || after.Mode().Perm() != 0o600 {
		return refused
	}
	var cfg struct {
		SocketPath    string `json:"socket_path"`
		Transport     string `json:"transport"`
		RelayCarriage *struct {
			Carrier string `json:"carrier"`
		} `json:"relay_carriage"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err = decoder.Decode(&cfg); err != nil {
		return refused
	}
	if err = decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return refused
	}
	if cfg.SocketPath != socket || cfg.Transport != "agent-packet-relay" || cfg.RelayCarriage == nil ||
		cfg.RelayCarriage.Carrier != "builtin" {
		return refused
	}
	return nil
}
