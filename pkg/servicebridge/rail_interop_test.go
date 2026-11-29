package servicebridge

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nativev1 "github.com/tosnetwork/ai/protocol/gen/tos/service/v1"
	"github.com/tosnetwork/ai/protocol/pkg/agentcarrier"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacket"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketseal"
	"github.com/tosnetwork/ai/protocol/pkg/buyeragent"
	"github.com/tosnetwork/ai/protocol/pkg/buyersdk"
	"github.com/tosnetwork/ai/protocol/pkg/mldsa44"
	"github.com/tosnetwork/ai/protocol/pkg/railwork"
)

// interopCards verifies cards and packets for the standalone buyer agent
// against the test chain's finalized Agents, as its production verifier
// does against the chain.
type interopCards struct {
	agents *switchableAgents
	owners ownersMap
	now    func() time.Time
}

func (c interopCards) VerifyProviderCard(ctx context.Context, verifier mldsa44.Verifier,
	source buyersdk.ProviderCardSource, capabilityID string, raw []byte,
) (buyersdk.VerifiedProviderCard, error) {
	packet, err := agentpacket.DecodeJSON(raw)
	owner, ownerErr := c.owners.CapabilityOwner(ctx, capabilityID)
	if err != nil || ownerErr != nil || packet.SenderAgentID != owner {
		return buyersdk.VerifiedProviderCard{}, buyersdk.ErrProviderCard
	}
	key, card, err := agentpacketseal.VerifyKeyCard(ctx, verifier, c.agents, packet, c.now())
	if err != nil {
		return buyersdk.VerifiedProviderCard{}, errors.Join(buyersdk.ErrProviderCard, err)
	}
	return buyersdk.VerifiedProviderCard{
		Source: source, CapabilityID: capabilityID, PacketJSON: raw, Key: key,
		Card: card, Checkpoint: 1, VerifiedAt: c.now(),
	}, nil
}

func (c interopCards) VerifyAgentCard(ctx context.Context, verifier mldsa44.Verifier, agentID string,
	raw []byte,
) (agentpacketseal.RecipientKey, agentpacketseal.KeyCard, error) {
	packet, err := agentpacket.DecodeJSON(raw)
	if err != nil || packet.SenderAgentID != agentID {
		return agentpacketseal.RecipientKey{}, agentpacketseal.KeyCard{}, buyersdk.ErrAgentCard
	}
	key, card, err := agentpacketseal.VerifyKeyCard(ctx, verifier, c.agents, packet, c.now())
	if err != nil {
		return key, card, errors.Join(buyersdk.ErrAgentCard, err)
	}
	return key, card, nil
}

func (c interopCards) VerifyPacket(ctx context.Context, verifier mldsa44.Verifier, packet agentpacket.Packet) error {
	if err := agentpacket.Verify(ctx, verifier, c.agents, &agentpacket.ReplayGuard{}, packet, c.now()); err != nil {
		return errors.Join(buyersdk.ErrPacketRefused, err)
	}
	return nil
}

// The end-to-end interoperation of the provider's rail lane with the
// standalone buyer agent over two real V2 relays: the buyer's task carries
// its contact grant, the provider admits it and takes the grant, and the
// provider's result (carrying the provider's own grant) arrives in the
// buyer's contact lane, never as a stranger deposit. Dropping the grant
// intake from the provider's admission point makes this test fail.
func TestTheProviderInteroperatesWithTheBuyerAgentOverTwoV2RelaysOnTheContactLane(t *testing.T) {
	ctx := context.Background()
	net := newRailNet(t, 2)
	seller := newRelayTestNode(t, net, testSeller)
	sellerCard := seller.card()

	buyerIdentity := net.chain.enroll(t, testBuyer, net.clock.Now())
	buyerState := privateTempDir(t)
	buyer, err := buyeragent.NewCarrier(ctx, buyeragent.CarrierConfig{
		StateDir: buyerState, BuyerAgentID: testBuyer, Network: &nativev1.NetworkDomain{NetworkId: "test"},
		Controller: testBuyer, ControllerKeyID: mustKeyID(t, packetKeys.KeyID(testBuyer)), Signer: packetKeys,
		Verifier: packetKeys, Cards: interopCards{
			agents: net.agents, owners: ownersMap{relayCapability: testSeller},
			now: net.clock.Now,
		},
		Relays: net.urls(), Now: net.clock.Now,
		Transport: buyeragent.TransportConfig{
			Delegation: buyerIdentity.delegation, Key: buyerIdentity.key,
			Verifier: net.verifier, Relay: net.dialRecorded, Directories: net.urls(),
			Directory: func(url string) (agentcarrier.Directory, error) { return net.dial(url) },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buyer.Close() })
	if _, err = buyer.LearnProviderCard(ctx, buyersdk.ProviderCardFromOffer, relayCapability, sellerCard); err != nil {
		t.Fatal(err)
	}
	// The buyer publishes its hint as its poll loop's first step.
	pollCtx, stopPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		buyer.RunPoll(pollCtx, nil, nil)
		close(pollDone)
	}()
	deadlineFor := func(cond func() bool) {
		t.Helper()
		limit := time.Now().Add(20 * time.Second)
		for !cond() {
			if time.Now().After(limit) {
				t.Fatal("timed out")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	requestID := uint64(3)
	now := net.clock.Now()
	record := buyersdk.CallRecord{
		RequestHash: hex.EncodeToString(testRequest[:]), BuyerWallet: "0:" + strings.Repeat("b2", 32),
		Actor: "0:" + hex.EncodeToString(testActor[:]), CapabilityID: relayCapability, CapabilityVersion: "1.0.0",
		PackageBase64: base64.StdEncoding.EncodeToString([]byte{1}), QuoteCommitment: relayQuoteCommitment,
		ExecutionID: strings.Repeat("e1", 32), RequestID: &requestID, CallTransactionLT: 7,
		CallTransactionHex: strings.Repeat("c1", 32), ExpiresAtUnix: uint64(now.Add(time.Hour).Unix()),
		ResponseSLASeconds: 3600,
	}
	view, err := buyer.DeliverTask(ctx, buyeragent.TaskDelivery{
		Record: record, Archive: []byte("source"), ExecutionNonce: strings.Repeat("e2", 32),
		ProviderAgentID: testSeller, ResponseDeadline: now.Add(2 * time.Hour), RetentionSeconds: 86400,
		ChainTime: now,
	})
	if err != nil || view.Delivered != view.Envelopes {
		t.Fatalf("the buyer's task was not carried: %+v %v", view, err)
	}

	// The provider takes the task in and admits it.
	seller.poll()
	var message Message
	for _, pending := range seller.pending() {
		if pending.Kind == FrameTask {
			message = pending
		}
	}
	if message.Kind != FrameTask {
		t.Fatalf("the task did not reach the provider; reports: %s", seller.reportText())
	}
	task, err := DecodeTask(message.Body)
	if err != nil || task.Header.Contact == "" {
		t.Fatalf("the buyer agent's task carries no contact grant: %v", err)
	}
	directory := filepath.Join(privateTempDir(t), "provider")
	if err = ensurePrivateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	var reports []string
	provider := &Provider{config: ProviderConfig{
		Directory: directory, Cards: seller.cards, Store: fixedArtifact("artifact"), Courier: seller.courier,
		RelayKeys: seller.carrier, Contacts: seller.carrier, Now: net.clock.Now,
		Report: func(stage string, err error) { reports = append(reports, stage+": "+err.Error()) },
	}}
	if err = provider.learnBuyerCard(ctx, message, task); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 0 {
		t.Fatalf("the buyer agent's grant was refused: %v", reports)
	}
	providerRecord := ProviderRecord{
		Schema: providerRecordSchema, State: ProviderDelivering, BuyerAgentID: testBuyer,
		CapabilityID: relayCapability, QuoteCommitment: relayQuoteCommitment, Actor: record.Actor,
		RequestID: requestID, RequestHash: record.RequestHash, ResponseHash: strings.Repeat("42", 32),
		ReceiptBOCBase64: base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
		RetentionEndUnix: uint64(now.Add(24 * time.Hour).Unix()),
	}
	// The buyer agent's poll loop has published its hint.
	deadlineFor(func() bool {
		_, resolveErr := seller.carrier.routes.Resolve(ctx, testBuyer,
			agentcarrier.Route{CardPacket: decodedCard(task.Header.BuyerKeyCard)})
		return resolveErr == nil
	})
	if err = provider.deliver(ctx, providerRecord); err != nil {
		t.Fatal(err)
	}

	// The buyer agent polls the result in.
	stopPoll()
	<-pollDone
	lookup := func(requestHash string) (buyeragent.InboundPurchase, bool, error) {
		if requestHash != record.RequestHash {
			return buyeragent.InboundPurchase{}, false, nil
		}
		return buyeragent.InboundPurchase{
			ProviderAgentID: testSeller, CapabilityID: relayCapability,
			QuoteCommitment: relayQuoteCommitment, Binding: railwork.Binding{
				ActorAccount: testActor,
				RequestID:    requestID, RequestHash: testRequest,
			},
		}, true, nil
	}
	var stored int
	deadlineFor(func() bool {
		poll, failures := buyer.Poll(ctx, lookup)
		if len(failures) != 0 {
			t.Logf("poll: %v", failures)
		}
		stored += poll.Stored
		return stored > 0
	})
	lanes := net.listedLanes(testBuyer)
	if len(lanes) == 0 {
		t.Fatal("the buyer agent listed nothing")
	}
	for _, lane := range lanes {
		if lane != "contact" {
			t.Fatalf("the provider's result reached the buyer agent on the %q lane: %v", lane, lanes)
		}
	}
	entries, err := os.ReadDir(filepath.Join(buyerState, "inbox", record.RequestHash))
	if err != nil || len(entries) == 0 {
		t.Fatalf("the buyer agent stored no result frame: %v", err)
	}
}

func mustKeyID(t *testing.T, text string) [mldsa44.KeyIDSize]byte {
	t.Helper()
	id, err := mldsa44.ParseKeyIDText(text)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
