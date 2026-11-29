package servicebridge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nativev1 "github.com/tosnetwork/ai/protocol/gen/tos/service/v1"
	"github.com/tosnetwork/ai/protocol/pkg/agenttransport"
	"github.com/tosnetwork/ai/protocol/pkg/mldsa44"
)

// relayPreflight is a ready provider on two V2 relays with its transport
// delegation and, when serve has run, the own card serve recorded and one
// held peer card.
func relayPreflight(t *testing.T, served bool) (*pfFixture, *railNet) {
	t.Helper()
	f := newPreflightFixture(t)
	// The lane refuses a state directory below a group-writable ancestor.
	for dir := f.config.StateDir; dir != filepath.Dir(dir) && strings.HasPrefix(dir, os.TempDir()+"/"); dir = filepath.Dir(dir) {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	net := newRailNet(t, 0)
	net.clock.now = pfChainNow
	net.relays = append(net.relays, net.startRelay(), net.startRelay())
	f.config.RelayURLs = net.urls()
	identity := net.chain.enroll(t, testSeller, net.clock.Now())
	f.config.TransportDelegationFile = filepath.Join(f.config.StateDir, "..", "transport-delegation")
	f.config.TransportDelegationFile = filepath.Clean(f.config.TransportDelegationFile)
	f.config.TransportSeedFile = filepath.Join(filepath.Dir(f.config.TransportDelegationFile), "transport-seed")
	writeFixtureFile(t, f.config.TransportDelegationFile, identity.delegation, 0o600)
	writeFixtureFile(t, f.config.TransportSeedFile, identity.key.Seed(), 0o600)
	f.env.RelayDial = net.dial
	f.chain.agent = &nativev1.NativeStateV1{Network: testNetwork, State: &nativev1.NativeStateV1_Agent{
		Agent: agentState(testSeller),
	}}
	f.env.PacketVerifier = func(NodeConfig) (mldsa44.Verifier, error) { return packetKeys, nil }
	if served {
		// serve opens the lane, records its own card in the status file
		// and holds a buyer card learned while the buyer was live; the
		// preflight's checkpoint no longer has that Agent.
		node := openRelayTestNode(t, f.config.StateDir, net, testSeller)
		buyer := newRelayTestNode(t, net, testBuyer)
		if err := node.cards.Learn(context.Background(), buyer.card(), testBuyer, ""); err != nil {
			t.Fatal(err)
		}
		if err := node.carrier.WriteStatus(); err != nil {
			t.Fatal(err)
		}
	}
	return f, net
}

func TestPreflightChecksTheRelaysTheOwnKeyCardAndThePeerCards(t *testing.T) {
	f, _ := relayPreflight(t, true)
	report, checks := f.run(t)
	for id, want := range map[string]string{
		"relay.config": CheckPass, "relay.transport": CheckPass, "relay.reachable": CheckPass,
		"relay.key": CheckPass, "relay.card": CheckPass, "relay.peers": CheckWarn,
	} {
		if checks[id].Status != want {
			t.Errorf("%s: %s (%s), want %s", id, checks[id].Status, checks[id].Message, want)
		}
	}
	if !report.OK {
		t.Fatalf("a ready relay node failed: %+v", report.Checks)
	}
	// The own card stops verifying once its signing controller leaves the
	// finalized policy.
	revoked := agentState(testSeller)
	revoked.Policy.Controllers[0].KeyId = packetKeys.KeyID(testBuyer)
	revoked.Policy.Controllers[0].Mldsa44PublicKey = packetKeys.PublicKey(testBuyer)
	f.chain.agent = &nativev1.NativeStateV1{Network: testNetwork, State: &nativev1.NativeStateV1_Agent{Agent: revoked}}
	if _, checks = f.run(t); checks["relay.card"].Status != CheckFail {
		t.Fatalf("a revoked own card: %+v", checks["relay.card"])
	}
}

// The real reader writes a checkpoint fence into the preflight's scratch
// directory on every registry read, including the own key card's, which
// runs after the chain checks: the directory must outlive them.
func TestPreflightKeepsTheCheckpointFencesUntilTheKeyCardIsChecked(t *testing.T) {
	f, _ := relayPreflight(t, true)
	opened := ""
	f.env.OpenChain = func(_ NodeConfig, checkpointDir string) (PreflightChain, error) {
		opened = checkpointDir
		f.chain.fenceDir = checkpointDir
		return f.chain, nil
	}
	report, checks := f.run(t)
	if checks["relay.card"].Status != CheckPass || checks["chain.capability"].Status != CheckPass || !report.OK {
		t.Fatalf("relay.card %+v, chain.capability %+v", checks["relay.card"], checks["chain.capability"])
	}
	if _, err := os.Stat(opened); opened == "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the scratch directory %q was left behind: %v", opened, err)
	}
}

func TestPreflightReportsAnUnservedLaneBadTransportFilesAndAPlaintextRelay(t *testing.T) {
	f, net := relayPreflight(t, false)
	_, checks := f.run(t)
	if checks["relay.key"].Status != CheckWarn || !strings.Contains(checks["relay.key"].Message, "has not recorded") {
		t.Fatalf("no recorded own card: %+v", checks["relay.key"])
	}
	// A relay that does not answer as a V2 relay fails reachability.
	net.relays[0].server.Close()
	if _, checks = f.run(t); checks["relay.reachable"].Status != CheckWarn {
		t.Fatalf("one relay down: %+v", checks["relay.reachable"])
	}
	// A seed file readable by others is refused.
	if err := os.Chmod(f.config.TransportSeedFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, checks = f.run(t); checks["relay.transport"].Status != CheckFail {
		t.Fatalf("a world-readable seed: %+v", checks["relay.transport"])
	}
	// A seed of another key than the delegation's is refused.
	other := newRailNet(t, 0).chain.enroll(t, testBuyer, net.clock.Now())
	if err := os.Remove(f.config.TransportSeedFile); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, f.config.TransportSeedFile, other.key.Seed(), 0o600)
	if _, checks = f.run(t); checks["relay.transport"].Status != CheckFail ||
		!strings.Contains(checks["relay.transport"].Message, "not the key") {
		t.Fatalf("a foreign seed: %+v", checks["relay.transport"])
	}
	// One relay is not enough for the V2 lane.
	f.config.RelayURLs = f.config.RelayURLs[:1]
	if _, checks = f.run(t); checks["relay.config"].Status != CheckFail {
		t.Fatalf("a single relay: %+v", checks["relay.config"])
	}
	f.config.RelayURLs = []string{"http://relay.example", "https://relay.example"}
	if _, checks = f.run(t); checks["relay.config"].Status != CheckFail {
		t.Fatalf("a plaintext relay outside loopback: %+v", checks["relay.config"])
	}
}

func TestPreflightRejectsTransportBeforeNotBefore(t *testing.T) {
	f, _ := relayPreflight(t, true)
	raw, err := os.ReadFile(f.config.TransportDelegationFile)
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := agenttransport.DecodeDelegation(raw)
	if err != nil {
		t.Fatal(err)
	}
	start := pfChainNow.Add(time.Hour)
	delegation.NotBefore = uint64(start.Unix())
	raw, err = delegation.Encode()
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, f.config.TransportDelegationFile, raw, 0o600)
	report, checks := f.run(t)
	check := checks["relay.transport"]
	if report.OK || check.Status != CheckFail || !strings.Contains(check.Message, start.UTC().Format(time.RFC3339)) {
		t.Fatalf("future transport delegation reported as ready: %+v, OK=%v", check, report.OK)
	}
}
