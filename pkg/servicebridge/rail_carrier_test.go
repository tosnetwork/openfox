package servicebridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tosnetwork/ai/execution/pkg/railgate"
	"github.com/tosnetwork/ai/protocol/pkg/agentcarrier"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketrelay"
	"github.com/tosnetwork/ai/protocol/pkg/agenttransport"
	"github.com/tosnetwork/ai/protocol/pkg/railwork"
)

// A message between two nodes crosses two real V2 relays: it is journaled,
// carried in two copies, verified and stored in the recipient's inbox, and
// no relay ever holds its plaintext.
func TestARailMessageCrossesTwoRealV2RelaysInTwoCopies(t *testing.T) {
	net := newRailNet(t, 2)
	buyer := newRelayTestNode(t, net, testBuyer)
	seller := newRelayTestNode(t, net, testSeller)
	buyer.learn(seller)
	if _, err := buyer.courier.Deliver(
		context.Background(),
		relayEnvelopeTo(testSeller),
		markedBody(3000),
	); err != nil {
		t.Fatal(err)
	}
	buyer.carrier.mu.Lock()
	copies := 0
	for id, entry := range buyer.carrier.index.Deliveries {
		copies = max(copies, entry.Copies)
		status, err := buyer.carrier.lane.Status(context.Background(), id)
		if err != nil || status.Generations == 0 {
			t.Errorf("delivery %s is not journaled: %+v %v", id, status, err)
		}
	}
	buyer.carrier.mu.Unlock()
	if copies != 2 {
		t.Fatalf("the packet is held at %d relays, want 2", copies)
	}
	view := seller.poll()
	messages := seller.pending()
	if len(messages) != 1 || !bytes.HasPrefix(messages[0].Body, []byte(plaintextMarker)) || view.Stored == 0 {
		t.Fatalf(
			"the seller holds %d messages after the poll %+v; reports: %s",
			len(messages),
			view,
			seller.reportText(),
		)
	}
	if messages[0].SenderAgentID != testBuyer {
		t.Fatalf("sender %s", messages[0].SenderAgentID)
	}
	for _, relay := range net.relays {
		if storeHolds(t, relay, []byte(plaintextMarker)) {
			t.Fatalf("relay %s held the plaintext", relay.URL)
		}
	}
}

// storeHolds reports whether any file of the relay's store holds needle.
func storeHolds(t *testing.T, relay *v2Relay, needle []byte) bool {
	t.Helper()
	found := false
	err := filepath.WalkDir(relay.dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, readErr := os.ReadFile(path)
		if readErr == nil && bytes.Contains(raw, needle) {
			found = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// Without a verified card of the recipient the rail lane is not a route:
// the send fails rather than being dropped, as before.
func TestASendWithoutAVerifiedHintHasNoRoute(t *testing.T) {
	net := newRailNet(t, 2)
	buyer := newRelayTestNode(t, net, testBuyer)
	routes := RoutedTransport{Relay: buyer.carrier}
	if routes.Route(context.Background(), testSeller) != RouteNone {
		t.Fatal("a recipient without a held card has a route")
	}
	_, err := buyer.courier.Deliver(context.Background(), relayEnvelopeTo(testSeller), markedBody(10))
	if !errors.Is(err, ErrNoPacketRoute) {
		t.Fatalf("a send without a route: %v", err)
	}
}

// railCarrierConfig is a lane configuration of the agent over net in dir.
func railCarrierConfig(t *testing.T, net *railNet, dir, agent string) RailCarrierConfig {
	t.Helper()
	if err := ensurePrivateDirectory(filepath.Join(dir, relayStateDir)); err != nil {
		t.Fatal(err)
	}
	identity := net.chain.enroll(t, agent, net.clock.Now())
	cards, err := OpenPeerCards(filepath.Join(dir, relayStateDir, relayPeersDir), packetKeys, net.agents, ownersMap{},
		net.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return RailCarrierConfig{
		StateDir: dir, AgentID: agent, Relays: net.urls(), Directories: net.urls(),
		Delegation: identity.delegation, TransportKey: identity.key, Verifier: net.verifier,
		Signer: testSigner(t, agent), Cards: cards, Receiver: &Receiver{LocalAgentID: agent},
		Relay: net.dialRecorded, Directory: func(url string) (agentcarrier.Directory, error) { return net.dial(url) },
		CardVerifier: packetKeys, CardResolver: net.agents, Now: net.clock.Now,
	}
}

// V2 does not migrate V1 state: a state directory that still holds the V1
// key directory is refused with the re-provisioning instruction.
func TestALaneOverRetiredV1StateIsRefused(t *testing.T) {
	net := newRailNet(t, 2)
	dir := privateTempDir(t)
	config := railCarrierConfig(t, net, dir, testSeller)
	if err := ensurePrivateDirectory(filepath.Join(dir, relayStateDir, legacyRelayKeysDir)); err != nil {
		t.Fatal(err)
	}
	carrier, err := OpenRailCarrier(context.Background(), config)
	if !errors.Is(err, ErrLegacyRelayState) || !strings.Contains(err.Error(), "re-provision") {
		if carrier != nil {
			_ = carrier.Close()
		}
		t.Fatalf("V1 state was not refused: %v", err)
	}
}

// The lane needs two relays and two directories, and a delegation of its
// own Agent for relay and hints.
func TestTheRailLaneConfigurationIsValidated(t *testing.T) {
	net := newRailNet(t, 2)
	other := net.chain.enroll(t, testBuyer, net.clock.Now())
	for name, edit := range map[string]func(*RailCarrierConfig){
		"one relay":                  func(c *RailCarrierConfig) { c.Relays = c.Relays[:1] },
		"one directory":              func(c *RailCarrierConfig) { c.Directories = c.Directories[:1] },
		"another Agent's delegation": func(c *RailCarrierConfig) { c.Delegation = other.delegation },
		"no transport key":           func(c *RailCarrierConfig) { c.TransportKey = nil },
		"a relative state dir":       func(c *RailCarrierConfig) { c.StateDir = "state" },
	} {
		config := railCarrierConfig(t, net, privateTempDir(t), testSeller)
		edit(&config)
		if carrier, err := OpenRailCarrier(context.Background(), config); err == nil {
			_ = carrier.Close()
			t.Errorf("%s was accepted", name)
		}
	}
}

// The status serve writes is what `status` reads without opening the
// single-writer lane; it carries the own card and the deliveries and never
// a private key or plaintext.
func TestServeWritesTheRailStatusAndStatusReadsIt(t *testing.T) {
	net := newRailNet(t, 2)
	buyer := newRelayTestNode(t, net, testBuyer)
	seller := newRelayTestNode(t, net, testSeller)
	buyer.learn(seller)
	if _, err := buyer.courier.Deliver(context.Background(), relayEnvelopeTo(testSeller), markedBody(10)); err != nil {
		t.Fatal(err)
	}
	if err := buyer.carrier.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := buyer.carrier.WriteStatus(); err != nil {
		t.Fatal(err)
	}
	report, err := ReadRelayDelivery(buyer.dir, net.urls())
	if err != nil || report.Status == nil {
		t.Fatalf("status: %+v %v", report, err)
	}
	status := report.Status
	if status.Card == nil || len(status.CardJSON) == 0 || len(status.Deliveries) != 1 ||
		status.Deliveries[0].Recipient != testSeller || status.Deliveries[0].Copies != 2 ||
		status.Publication.HintTargets == 0 {
		t.Fatalf("status: %+v", status)
	}
	raw, err := os.ReadFile(filepath.Join(buyer.dir, relayStateDir, relayStatusFile))
	if err != nil {
		t.Fatal(err)
	}
	seed := buyer.carrier.config.TransportKey.Seed()
	for _, secret := range [][]byte{
		[]byte(plaintextMarker), []byte(hex.EncodeToString(seed)),
		[]byte(base64.StdEncoding.EncodeToString(seed)),
	} {
		if bytes.Contains(raw, secret) {
			t.Fatal("the status file holds plaintext or the transport seed")
		}
	}
	// A node that never served reports only its configuration.
	empty, err := ReadRelayDelivery(privateTempDir(t), net.urls())
	if err != nil || empty.Status != nil {
		t.Fatalf("unserved status: %+v %v", empty, err)
	}
}

// The long card the offer file and the gateway card carry is reused while
// it runs at least the reuse floor, so a cover recomputed every pass does
// not issue a card every pass; past the floor a successor is issued.
func TestTheLongCardIsReusedUntilItsFloor(t *testing.T) {
	net := newRailNet(t, 2)
	node := newRelayTestNode(t, net, testSeller)
	cover := func() uint64 { return offerCardCover(uint64(net.clock.Now().Unix())) }
	first, err := node.carrier.Current(context.Background(), cover())
	if err != nil {
		t.Fatal(err)
	}
	net.clock.Advance(time.Hour)
	again, err := node.carrier.Current(context.Background(), cover())
	if err != nil || again.KeyID != first.KeyID {
		t.Fatalf("the long card was not reused: %v", err)
	}
	net.clock.Advance(railLongCoverFloor)
	next, err := node.carrier.Current(context.Background(), cover())
	if err != nil || next.KeyID == first.KeyID || next.NotAfterUnix < cover() {
		t.Fatalf("no successor long card past the floor: %v", err)
	}
}

// contactFixture is a provider with a delivered result for a buyer, both on
// the V2 rail lane.
type contactFixture struct {
	net      *railNet
	seller   *relayTestNode
	buyerN   *relayTestNode
	provider *Provider
	record   ProviderRecord
	reports  []string
}

func newContactFixture(t *testing.T) *contactFixture {
	t.Helper()
	f := &contactFixture{net: newRailNet(t, 2)}
	f.seller = newRelayTestNode(t, f.net, testSeller)
	f.buyerN = newRelayTestNode(t, f.net, testBuyer)
	f.buyerN.learn(f.seller)
	directory := filepath.Join(privateTempDir(t), "provider")
	if err := ensurePrivateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	f.provider = &Provider{config: ProviderConfig{
		Directory: directory, Cards: f.seller.cards, Store: fixedArtifact("artifact"), Courier: f.seller.courier,
		RelayKeys: f.seller.carrier, Contacts: f.seller.carrier, Now: f.net.clock.Now,
		Report: func(stage string, err error) { f.reports = append(f.reports, stage+": "+err.Error()) },
	}}
	retention := uint64(f.net.clock.Now().Add(20 * 24 * time.Hour).Unix())
	f.record = ProviderRecord{
		Schema: providerRecordSchema, State: ProviderDelivering, BuyerAgentID: testBuyer,
		CapabilityID: relayCapability, QuoteCommitment: relayQuoteCommitment,
		Actor: "0:" + hex.EncodeToString(testActor[:]), RequestID: 3, RequestHash: hex.EncodeToString(testRequest[:]),
		ResponseHash: strings.Repeat("42", 32), ReceiptBOCBase64: base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
		RetentionEndUnix: retention,
	}
	return f
}

// deliverToSeller has the buyer node send a message of kind and the
// provider poll it in.
func (f *contactFixture) deliverToSeller(t *testing.T, kind byte, requestID uint64, body []byte) Message {
	t.Helper()
	envelope := relayEnvelopeTo(testSeller)
	envelope.Kind, envelope.RequestID = kind, requestID
	envelope.CapabilityID, envelope.QuoteCommitment = relayCapability, relayQuoteCommitment
	if _, err := f.buyerN.courier.Deliver(context.Background(), envelope, body); err != nil {
		t.Fatal(err)
	}
	f.seller.poll()
	for _, message := range f.seller.pending() {
		if message.Kind == kind && message.RequestID == requestID {
			return message
		}
	}
	t.Fatalf("the message did not arrive; reports: %s", f.seller.reportText())
	return Message{}
}

// sendTask has the buyer send a task carrying its card and grant.
func (f *contactFixture) sendTask(t *testing.T, grant railwork.ContactGrant) (Message, Task) {
	t.Helper()
	body, err := EncodeTask(Task{
		Header: TaskHeader{
			BuyerAgentID: testBuyer, BuyerWallet: "0:" + strings.Repeat("b2", 32), CapabilityID: relayCapability,
			CapabilityVersion: "1.0.0", ExecutionID: strings.Repeat("e1", 32), ExecutionNonce: strings.Repeat("e2", 32),
			RequestID: 3, CallLT: 1, CallHash: strings.Repeat("c1", 32),
			BuyerKeyCard: base64.StdEncoding.EncodeToString(f.buyerN.card()), Contact: grant,
		},
		Package: []byte{1}, Archive: []byte{2},
	})
	if err != nil {
		t.Fatal(err)
	}
	message := f.deliverToSeller(t, FrameTask, 3, body)
	task, err := DecodeTask(message.Body)
	if err != nil {
		t.Fatal(err)
	}
	return message, task
}

// hasContact reports whether the provider holds a contact credential for
// the buyer at every relay.
func (f *contactFixture) hasContact(t *testing.T) bool {
	t.Helper()
	for _, relay := range f.net.urls() {
		_, ok, err := f.seller.carrier.credentials.Contact(context.Background(), testBuyer, relay)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return false
		}
	}
	return true
}

// The red control of contact intake: the buyer's grant is taken only at
// the admission point (a task the gate admitted), only for the message's
// verified sender, and the result then lands in the buyer's contact lane,
// not as a stranger deposit. Taking the grant at storage instead of at
// admission, or not taking it, fails this test.
func TestTheBuyersGrantIsTakenOnlyAtAdmissionAndTheResultUsesTheContactLane(t *testing.T) {
	f := newContactFixture(t)
	grant, err := f.buyerN.carrier.IssueContact(context.Background(), testSeller)
	if err != nil {
		t.Fatal(err)
	}
	message, task := f.sendTask(t, grant)
	if task.Header.Contact != grant {
		t.Fatal("the task lost its contact grant")
	}
	if f.hasContact(t) {
		t.Fatal("the grant was taken when the task was stored, before admission")
	}
	if err = f.provider.learnBuyerCard(context.Background(), message, task); err != nil {
		t.Fatal(err)
	}
	if !f.hasContact(t) {
		t.Fatalf("the admitted task's grant was not taken; reports: %v", f.reports)
	}
	if err = f.provider.deliver(context.Background(), f.record); err != nil {
		t.Fatal(err)
	}
	f.buyerN.poll()
	lanes := f.net.listedLanes(testBuyer)
	if len(lanes) == 0 {
		t.Fatal("the buyer listed nothing")
	}
	for _, lane := range lanes {
		if lane != "contact" {
			t.Fatalf("the result arrived on the %q lane: %v", lane, lanes)
		}
	}
	var result *Message
	for _, pending := range f.buyerN.pending() {
		if pending.Kind == FrameResult {
			result = &pending
		}
	}
	if result == nil {
		t.Fatal("the result did not arrive")
	}
	decoded, err := railwork.DecodeResult(result.Body)
	if err != nil || decoded.Header.Contact == "" {
		t.Fatalf("the result carries no contact grant of the provider: %v", err)
	}
}

// Without the buyer's grant the result is still delivered, as a stranger
// deposit: the grant is optional and never withholds a result.
func TestWithoutAGrantTheResultIsAStrangerDeposit(t *testing.T) {
	f := newContactFixture(t)
	message, task := f.sendTask(t, "")
	if err := f.provider.learnBuyerCard(context.Background(), message, task); err != nil {
		t.Fatal(err)
	}
	if err := f.provider.deliver(context.Background(), f.record); err != nil {
		t.Fatal(err)
	}
	f.buyerN.poll()
	lanes := f.net.listedLanes(testBuyer)
	if len(lanes) == 0 || lanes[0] != "stranger" {
		t.Fatalf("lanes %v", lanes)
	}
}

// A grant that is not the sender's own (here the buyer forwards the grant a
// third Agent issued) is refused and stores nothing; the work is unaffected.
func TestAGrantOfAnotherAgentIsRefusedAndStoresNothing(t *testing.T) {
	f := newContactFixture(t)
	third := newRelayTestNode(t, f.net, relayThird)
	foreign, err := third.carrier.IssueContact(context.Background(), testSeller)
	if err != nil {
		t.Fatal(err)
	}
	message, task := f.sendTask(t, foreign)
	routes := filepath.Join(f.seller.dir, relayStateDir, railLaneDir, "routes-rail")
	before := treeDigest(t, routes)
	if err = f.provider.learnBuyerCard(context.Background(), message, task); err != nil {
		t.Fatalf("a refused grant failed the admission: %v", err)
	}
	if f.hasContact(t) {
		t.Fatal("another Agent's grant was stored for the buyer")
	}
	// Nothing about the peer is remembered for a refused grant either.
	if after := treeDigest(t, routes); after != before {
		t.Fatalf("a refused grant changed the route store:\n before %s\n after  %s", before, after)
	}
	if len(f.reports) != 1 || !strings.HasPrefix(f.reports[0], "relay.contact: ") {
		t.Fatalf("the refused grant was not reported once: %v", f.reports)
	}
	if !f.seller.cards.Has(testBuyer) {
		t.Fatal("the buyer's card was not taken although its grant was refused")
	}
}

// A message whose completing packet the lane did not see (a direct socket,
// or a restart since) has its grant skipped, never trusted unverified.
func TestAGrantWithoutItsVerifiedPacketIsSkipped(t *testing.T) {
	f := newContactFixture(t)
	grant, err := f.buyerN.carrier.IssueContact(context.Background(), testSeller)
	if err != nil {
		t.Fatal(err)
	}
	message, task := f.sendTask(t, grant)
	message.Key = "a-message-the-lane-never-saw"
	if err = f.provider.learnBuyerCard(context.Background(), message, task); err != nil {
		t.Fatal(err)
	}
	if f.hasContact(t) {
		t.Fatal("a grant was taken without its verified packet")
	}
}

// The acknowledgement path takes a grant too, tied to the delivered
// result: an acknowledgement of no delivered request takes nothing.
func TestTheAcknowledgementGrantIsTakenOnlyForTheDeliveredResult(t *testing.T) {
	f := newContactFixture(t)
	key := railgate.SlotKey{
		QuoteCommitment: f.record.QuoteCommitment, Actor: f.record.Actor,
		RequestID: f.record.RequestID,
	}
	if err := f.provider.store(key, f.record, true); err != nil {
		t.Fatal(err)
	}
	grant, err := f.buyerN.carrier.IssueContact(context.Background(), testSeller)
	if err != nil {
		t.Fatal(err)
	}
	var responseHash [32]byte
	if _, err = hex.Decode(responseHash[:], []byte(f.record.ResponseHash)); err != nil {
		t.Fatal(err)
	}
	body, err := railwork.EncodeAckWithContact(responseHash, f.buyerN.card(), grant)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.provider.HandleAck(context.Background(), f.deliverToSeller(t, FrameResultAck, 99, body)); err == nil {
		t.Fatal("an acknowledgement of no delivered request was taken")
	}
	if f.hasContact(t) {
		t.Fatal("an acknowledgement of no delivered request stored a grant")
	}
	if err = f.provider.HandleAck(context.Background(), f.deliverToSeller(t, FrameResultAck, 3, body)); err != nil {
		t.Fatal(err)
	}
	if !f.hasContact(t) {
		t.Fatalf("the acknowledgement's grant was not taken; reports: %v", f.reports)
	}
}

// treeDigest lists every file below root with its content digest; a missing
// root lists nothing.
func treeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || entry.IsDir() || entry.Name() == "lock" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(raw)
		lines = append(lines, strings.TrimPrefix(path, root)+"="+hex.EncodeToString(digest[:8]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, ",")
}

// offer opens the lane while no node serves; while serve holds it, offer
// fails and says to stop serve, whichever of the lane's stores refuses first.
func TestOfferWhileServeHoldsTheLaneNamesServe(t *testing.T) {
	net := newRailNet(t, 2)
	serving := newRelayTestNode(t, net, testSeller)
	config := serving.carrier.config
	config.Cards, config.Receiver, config.Directory = nil, &Receiver{}, nil
	carrier, err := openRailLane(context.Background(), config)
	if err == nil {
		_ = carrier.Close()
		t.Fatal("a second lane opened beside the serving one")
	}
	if !errors.Is(err, agentcarrier.ErrStorage) || !strings.Contains(err.Error(), "stop `serve` first") {
		t.Fatalf("the refusal does not name serve: %v", err)
	}
	if err = serving.carrier.Close(); err != nil {
		t.Fatal(err)
	}
	carrier, err = openRailLane(context.Background(), config)
	if err != nil {
		t.Fatalf("offer could not open the lane once serve stopped: %v", err)
	}
	if err = carrier.Close(); err != nil {
		t.Fatal(err)
	}
}

// An acknowledgement of an existing record from another sender, or naming
// another result, is refused: it moves nothing and takes no grant.
func TestAnAcknowledgementFromAnotherSenderOrOfAnotherResultIsRefused(t *testing.T) {
	f := newContactFixture(t)
	key := railgate.SlotKey{
		QuoteCommitment: f.record.QuoteCommitment, Actor: f.record.Actor,
		RequestID: f.record.RequestID,
	}
	if err := f.provider.store(key, f.record, true); err != nil {
		t.Fatal(err)
	}
	grant, err := f.buyerN.carrier.IssueContact(context.Background(), testSeller)
	if err != nil {
		t.Fatal(err)
	}
	var right, wrong [32]byte
	if _, err = hex.Decode(right[:], []byte(f.record.ResponseHash)); err != nil {
		t.Fatal(err)
	}
	wrong[0] = 0x24
	ack := func(sender string, responseHash [32]byte) Message {
		t.Helper()
		body, encodeErr := railwork.EncodeAckWithContact(responseHash, nil, grant)
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		return Message{
			Key: "ack-" + sender + hex.EncodeToString(responseHash[:4]), SenderAgentID: sender,
			Kind: FrameResultAck, ActorAccount: testActor, RequestID: f.record.RequestID, RequestHash: testRequest,
			Body: body, Packet: PacketFields{CapabilityID: relayCapability, QuoteCommitment: relayQuoteCommitment},
		}
	}
	for name, message := range map[string]Message{
		"another sender": ack(relayThird, right),
		"another result": ack(testBuyer, wrong),
	} {
		if ackErr := f.provider.HandleAck(context.Background(), message); ackErr == nil ||
			!strings.Contains(ackErr.Error(), "not from this request's buyer for its result") {
			t.Errorf("%s: %v", name, ackErr)
		}
	}
	stored, found, err := f.provider.load(key)
	if err != nil || !found || stored.State != ProviderDelivering {
		t.Fatalf("a refused acknowledgement moved the record: %+v %v", stored, err)
	}
	if f.hasContact(t) {
		t.Fatal("a refused acknowledgement took a grant")
	}
}

// An expired grant, or one whose delegation pass is past its freshness
// window on the lane's clock, is refused before the peer's route is
// resolved: the route store stays byte-identical.
func TestAnExpiredOrStaleGrantIsRefusedAndStoresNothing(t *testing.T) {
	for name, age := range map[string]func(f *contactFixture){
		// Issued, then held past its three-day lifetime before the task.
		"an expired credential": func(f *contactFixture) {
			f.net.clock.Advance(agentcarrier.ContactLifetime + time.Hour)
		},
		// The lane's clock runs past the verifier's freshness window. The
		// resolver refuses the same stale pass without storing, so this
		// case also holds without the precheck's freshness test; that test
		// closes the gap between the resolve and ReceiveContact's check.
		"a stale delegation pass": func(f *contactFixture) {
			f.seller.skew.Store(int64(agenttransport.RefuseAfter + time.Minute))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newContactFixture(t)
			grant, err := f.buyerN.carrier.IssueContact(context.Background(), testSeller)
			if err != nil {
				t.Fatal(err)
			}
			stale := name == "a stale delegation pass"
			if !stale {
				age(f)
			}
			message, task := f.sendTask(t, grant)
			if stale {
				age(f)
			}
			routes := filepath.Join(f.seller.dir, relayStateDir, railLaneDir, "routes-rail")
			before := treeDigest(t, routes)
			if err = f.provider.learnBuyerCard(context.Background(), message, task); err != nil {
				t.Fatalf("a refused grant failed the admission: %v", err)
			}
			if after := treeDigest(t, routes); after != before {
				t.Fatalf("a refused grant changed the route store:\n before %s\n after  %s", before, after)
			}
			if f.hasContact(t) {
				t.Fatal("the grant was stored")
			}
			if len(f.reports) != 1 || !strings.HasPrefix(f.reports[0], "relay.contact: ") {
				t.Fatalf("the refused grant was not reported once: %v", f.reports)
			}
		})
	}
}

func TestInvalidRailDirectoriesReleaseWriterLocks(t *testing.T) {
	network := newRailNet(t, 2)
	config := railCarrierConfig(t, network, privateTempDir(t), testSeller)
	invalid := config
	invalid.Directories = []string{config.Directories[0], config.Directories[0]}
	if carrier, err := OpenRailCarrier(context.Background(), invalid); err == nil {
		carrier.Close()
		t.Fatal("duplicate directories accepted")
	}
	carrier, err := OpenRailCarrier(context.Background(), config)
	if err != nil {
		t.Fatalf("valid retry after failed open: %v", err)
	}
	t.Cleanup(func() { _ = carrier.Close() })
}

func TestPaidRouteRequiresAUsableRelayClient(t *testing.T) {
	ctx := context.Background()
	network := newRailNet(t, 2)
	newRelayTestNode(t, network, testSeller)
	config := railCarrierConfig(t, network, privateTempDir(t), testBuyer)
	refused := map[string]bool{}
	config.Relay = func(url string) (agentcarrier.Relay, error) {
		if refused[url] {
			return nil, errors.New("local factory refuses this URL")
		}
		return network.dialRecorded(url)
	}
	carrier, err := OpenRailCarrier(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = carrier.Close() })
	routed := RoutedTransport{Relay: carrier}
	if got := routed.Route(ctx, testSeller); got != RouteRelay {
		t.Fatalf("verified hint fixture: got %s", got)
	}
	refused[config.Relays[0]] = true
	if got := routed.Route(ctx, testSeller); got != RouteRelay {
		t.Fatalf("a second usable relay should preserve the route: got %s", got)
	}
	refused[config.Relays[1]] = true
	if got := routed.Route(ctx, testSeller); got != RouteNone {
		t.Fatalf("paid route passed with every relay refused by the local factory: %s", got)
	}
}

type undescribedRelay struct {
	agentcarrier.Relay
	deposits *atomic.Int32
}

func (r undescribedRelay) Deposit(ctx context.Context, raw, credential []byte, holder ed25519.PrivateKey) error {
	r.deposits.Add(1)
	return r.Relay.Deposit(ctx, raw, credential, holder)
}

func (undescribedRelay) Describe(context.Context) (agentpacketrelay.V2Description, error) {
	return agentpacketrelay.V2Description{}, errors.New("description refused")
}

func TestPaidRouteRejectsRelaysThatRefuseDescribe(t *testing.T) {
	ctx := context.Background()
	network := newRailNet(t, 2)
	seller := newRelayTestNode(t, network, testSeller)
	var deposits atomic.Int32
	config := railCarrierConfig(t, network, privateTempDir(t), testBuyer)
	config.Relay = func(url string) (agentcarrier.Relay, error) {
		relay, err := network.dialRecorded(url)
		if err != nil {
			return nil, err
		}
		return undescribedRelay{Relay: relay, deposits: &deposits}, nil
	}
	carrier, err := OpenRailCarrier(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = carrier.Close() })
	carrier.Cards.AllowLoopbackRelays(true)
	if learnErr := carrier.Cards.Learn(ctx, seller.card(), testSeller, ""); learnErr != nil {
		t.Fatal(learnErr)
	}

	courier, err := OpenCourier(
		filepath.Join(privateTempDir(t), "outbox"),
		testSigner(t, testBuyer),
		RoutedTransport{Relay: carrier},
	)
	if err != nil {
		t.Fatal(err)
	}
	err = courier.checkPaidRoute(ctx, testSeller)
	if !errors.Is(err, agentcarrier.ErrUnavailable) {
		t.Fatalf("payment route accepted relays that refused Describe: %v", err)
	}
	for _, url := range network.urls() {
		if !strings.Contains(err.Error(), url+": description refused") {
			t.Fatalf("missing diagnostic for %s: %v", url, err)
		}
	}
	if _, err := courier.Deliver(ctx, relayEnvelopeTo(testSeller), markedBody(10)); err == nil ||
		!strings.Contains(err.Error(), "carrier-unavailable") {
		t.Fatalf("delivery did not report the same relay failure: %v", err)
	}
	if got := deposits.Load(); got != 0 {
		t.Fatalf("delivery tried %d deposits after Describe failed", got)
	}
}
