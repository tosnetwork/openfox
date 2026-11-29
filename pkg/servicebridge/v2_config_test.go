package servicebridge

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestV2NodeConfigRefusesRetiredCarriers(t *testing.T) {
	valid := filepath.Join(t.TempDir(), "valid.json")
	if err := os.WriteFile(valid, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNodeConfig(valid); err != nil {
		t.Fatalf("valid private config: %v", err)
	}

	for _, raw := range []string{`{"messenger_socket":"/retired/daemon.sock"}`, `{"chat":null}`} {
		t.Run(raw, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "node.json")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadNodeConfig(path); err == nil {
				t.Fatal("retired carrier configuration was accepted")
			}
		})
	}
}

func TestANodeWithoutRelaysHasNoContactIssuer(t *testing.T) {
	if (&Node{}).contacts() != nil {
		t.Fatal("typed nil rail exposed as contact issuer")
	}
}

func TestRailRoutingUsesTheVerifiedHintWithoutAnImportedCard(t *testing.T) {
	network := newRailNet(t, 2)
	buyer := newRelayTestNode(t, network, testBuyer)
	seller := newRelayTestNode(t, network, testSeller)
	if buyer.cards.Has(testSeller) {
		t.Fatal("fixture imported a peer card")
	}
	routed := RoutedTransport{Relay: buyer.carrier}
	if routed.Route(context.Background(), testSeller) != RouteRelay {
		t.Fatal("a valid directory hint was not a relay route")
	}
	if _, err := buyer.courier.Deliver(context.Background(), relayEnvelopeTo(testSeller), markedBody(64)); err != nil {
		t.Fatal(err)
	}
	seller.poll()
	if len(seller.pending()) != 1 {
		t.Fatal("hint-routed message not durably delivered")
	}
}

func TestV2RelayFactoryPreservesTheLoopbackBoundary(t *testing.T) {
	public := NodeConfig{RelayURLs: []string{"https://relay-a.invalid", "https://relay-b.invalid"}}
	dial, err := relayDialerFor(public, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = dial("http://127.0.0.1:18841"); err == nil {
		t.Fatal("public deployment accepted a peer loopback relay")
	}
	local := NodeConfig{RelayURLs: []string{"http://127.0.0.1:18841", "http://127.0.0.1:18842"}}
	dial, err = relayDialerFor(local, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = dial("http://127.0.0.1:18843"); err != nil {
		t.Fatalf("local test relay: %v", err)
	}
}
