package tosmessenger

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tosnetwork/ai/messenger/pkg/localapi"

	"github.com/tosnetwork/openfox/pkg/bus"
	"github.com/tosnetwork/openfox/pkg/config"
)

func TestClientUsesTheCurrentDaemonRequestSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	got := make(chan string, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		var readErr error
		var prefix [4]byte
		if _, readErr = io.ReadFull(conn, prefix[:]); readErr != nil {
			return
		}
		n := binary.BigEndian.Uint32(prefix[:])
		if n == 0 || n > localapi.MaxFrameBytes {
			return
		}
		raw := make([]byte, n)
		if _, readErr = io.ReadFull(conn, raw); readErr != nil {
			return
		}
		request, decodeErr := localapi.DecodeRequest(raw)
		if decodeErr != nil {
			return
		}
		got <- request.Schema
		response, encodeErr := localapi.EncodeResponse(localapi.Response{OK: true})
		if encodeErr != nil {
			return
		}
		// The production encoder already supplies its length prefix.
		_ = writeAll(conn, response)
	}()
	if _, err = callLocal(
		context.Background(),
		path,
		time.Second,
		localRequest{Op: "inbox.pending", Limit: 1},
	); err != nil {
		t.Fatal(err)
	}
	if schema := <-got; schema != localapi.RequestSchema {
		t.Fatalf("emitted retired request schema %q", schema)
	}
}

func answeringRuntime(t *testing.T, socket string) {
	t.Helper()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			body, err := localapi.ReadFrame(conn)
			if err == nil {
				_, err = localapi.DecodeRequest(body)
			}
			if err == nil {
				response, e := localapi.EncodeResponse(localapi.Response{OK: true})
				if e == nil {
					_ = writeAll(conn, response)
				}
			}
			_ = conn.Close()
		}
	}()
}

func TestChannelRefusesExternalCarrierBeforePolling(t *testing.T) {
	root := t.TempDir()
	socket := filepath.Join(root, "runtime.sock")
	profile := filepath.Join(root, "daemon.json")
	if err := os.WriteFile(
		profile,
		[]byte(`{"socket_path":"`+socket+`","transport":"agent-packet-relay","relay_carriage":{"carrier":"external"}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	answeringRuntime(t, socket)
	var settings config.TOSMessengerSettings
	raw, err := json.Marshal(map[string]string{"socket_path": socket, "daemon_config_file": profile})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	channel, err := New(&config.Channel{}, &settings, bus.NewMessageBus())
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Stop(context.Background())
	if err = channel.Start(context.Background()); err == nil {
		t.Fatal("external carriage was started")
	}
	if channel.IsRunning() {
		t.Fatal("refused carrier is marked running")
	}
}

func TestBuiltinProfileBindsSocketCarrierAndPrivateBytes(t *testing.T) {
	root := t.TempDir()
	socket := filepath.Join(root, "runtime.sock")
	profile := filepath.Join(root, "daemon.json")
	valid := `{"socket_path":"` + socket + `","transport":"agent-packet-relay","relay_carriage":{"carrier":"builtin"}}`
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(profile, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(valid)
	if err := checkBuiltinProfile(profile, socket); err != nil {
		t.Fatalf("valid builtin profile: %v", err)
	}
	for _, raw := range []string{
		strings.Replace(valid, "builtin", "external", 1),
		strings.Replace(valid, "agent-packet-relay", "none", 1),
		strings.Replace(valid, "runtime.sock", "other.sock", 1),
		valid + ` {}`, `[]`, `{`,
	} {
		write(raw)
		if err := checkBuiltinProfile(profile, socket); err == nil {
			t.Fatal("invalid profile accepted")
		}
	}
	write(valid)
	if err := os.Chmod(profile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkBuiltinProfile(profile, socket); err == nil {
		t.Fatal("public profile accepted")
	}
	if err := os.Chmod(profile, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "linked.json")
	if err := os.Symlink(profile, link); err != nil {
		t.Fatal(err)
	}
	if err := checkBuiltinProfile(link, socket); err == nil {
		t.Fatal("linked profile accepted")
	}
	if err := checkBuiltinProfile("", socket); err == nil {
		t.Fatal("missing profile accepted")
	}
}

func TestChannelStartsOnlyThroughTheBuiltinRuntimeSocket(t *testing.T) {
	root := t.TempDir()
	socket := filepath.Join(root, "runtime.sock")
	profile := filepath.Join(root, "daemon.json")
	raw := `{"socket_path":"` + socket + `","transport":"agent-packet-relay","relay_carriage":{"carrier":"builtin"}}`
	if err := os.WriteFile(profile, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	answeringRuntime(t, socket)
	settings := &config.TOSMessengerSettings{SocketPath: socket, DaemonConfigFile: profile}
	channel, err := New(&config.Channel{AllowFrom: []string{"*"}}, settings, bus.NewMessageBus())
	if err != nil {
		t.Fatal(err)
	}
	if err = channel.Start(context.Background()); err != nil {
		t.Fatalf("builtin start: %v", err)
	}
	if !channel.IsRunning() {
		t.Fatal("builtin runtime not marked running")
	}
	if err = channel.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if channel.IsRunning() {
		t.Fatal("stopped runtime marked running")
	}
}
