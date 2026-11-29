package servicebridge

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	nativev1 "github.com/tosnetwork/ai/protocol/gen/tos/service/v1"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacket"
	"github.com/tosnetwork/ai/protocol/pkg/mldsa44"
	"github.com/tosnetwork/ai/protocol/pkg/serviceactor"
)

// maxPacketJSON bounds one inbound packet body: the Messenger event bound.
const maxPacketJSON = 128 << 10

// RegistrySessions opens finalized sessions that resolve registry objects.
type RegistrySessions interface {
	BeginRegistrySession(ctx context.Context) (serviceactor.Session, error)
}

// FinalizedAgents resolves Agent state from one fresh finalized checkpoint
// per lookup.
type FinalizedAgents struct {
	Sessions RegistrySessions
	Timeout  time.Duration
}

// ResolveAgent implements agentpacket.AgentResolver.
func (f FinalizedAgents) ResolveAgent(agentID string) (*nativev1.AgentStateV1, bool, error) {
	if f.Sessions == nil || !agentIDPattern.MatchString(agentID) {
		return nil, false, errors.New("servicebridge: invalid Agent resolution")
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	session, err := f.Sessions.BeginRegistrySession(ctx)
	if err != nil {
		return nil, false, err
	}
	state, found, err := session.ResolveRegistry(ctx, agentID)
	if err != nil || !found {
		return nil, false, err
	}
	agent := state.GetAgent()
	if agent == nil || agent.GetAgentId() != agentID {
		return nil, false, errors.New("servicebridge: the registry object is not that Agent")
	}
	return agent, true, nil
}

// Receiver serves the owner-private socket the Messenger posts verified
// Agent Packets to. It verifies every packet again against finalized state,
// stores its frame durably, and only then answers 202, so the Messenger
// keeps any packet this process has not durably taken.
type Receiver struct {
	LocalAgentID string
	Resolver     agentpacket.AgentResolver
	Verifier     mldsa44.Verifier
	Inbox        *Inbox
	// Notify is called after a message completes or a duplicate frame of a
	// processed message arrives. It must not block for long.
	Notify func(InboxStatus, Message)
	Now    func() time.Time
}

func (r *Receiver) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || request.URL.Path != "/v1/agent-packet" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	status, message, err := r.accept(request.Context(), request.Body)
	if err != nil {
		http.Error(w, "refused", http.StatusUnprocessableEntity)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	if r.Notify != nil && status != InboxPartial && message != nil {
		r.Notify(status, *message)
	}
}

func (r *Receiver) accept(ctx context.Context, body io.Reader) (InboxStatus, *Message, error) {
	if r == nil || r.Resolver == nil || r.Verifier == nil || r.Inbox == nil ||
		!agentIDPattern.MatchString(r.LocalAgentID) {
		return 0, nil, errors.New("servicebridge: receiver is not configured")
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxPacketJSON+1))
	if err != nil {
		return 0, nil, errors.New("servicebridge: packet body is outside its bounds")
	}
	status, message, _, err := r.acceptPacket(ctx, raw)
	return status, message, err
}

// acceptPacket runs one packet through the receiver's checks and stores its
// frame durably. transient reports a failure that may pass later (finalized
// state or the signature helper unavailable, or the durable write failing);
// every other failure is the packet's own and permanent.
func (r *Receiver) acceptPacket(ctx context.Context, raw []byte) (InboxStatus, *Message, bool, error) {
	if r == nil || r.Resolver == nil || r.Verifier == nil || r.Inbox == nil ||
		!agentIDPattern.MatchString(r.LocalAgentID) {
		return 0, nil, true, errors.New("servicebridge: receiver is not configured")
	}
	if len(raw) == 0 || len(raw) > maxPacketJSON {
		return 0, nil, false, errors.New("servicebridge: packet body is outside its bounds")
	}
	packet, err := agentpacket.DecodeJSON(raw)
	if err != nil {
		return 0, nil, false, err
	}
	if packet.RecipientAgentID != r.LocalAgentID {
		return 0, nil, false, errors.New("servicebridge: the packet names another recipient")
	}
	// Purpose is enforced before any verification or write: what reaches the
	// rail (the rail key, the rail receiver socket) must be a rail frame. A
	// chat relay frame here is refused for good.
	if !isRailPayload(packet.Payload) {
		return 0, nil, false, errors.New("servicebridge: the packet does not carry a rail frame")
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	resolver := &recordingResolver{next: r.Resolver}
	// Replay is handled by the durable inbox; the guard here only lets
	// agentpacket.Verify run every signature and finalized-state check.
	if err = agentpacket.Verify(ctx, r.Verifier, resolver, &agentpacket.ReplayGuard{}, packet, now()); err != nil {
		transient := resolver.failed() || errors.Is(err, mldsa44.ErrUnavailable) || ctx.Err() != nil
		return 0, nil, transient, err
	}
	frame, err := DecodeFrame(packet.Payload)
	if err != nil {
		return 0, nil, false, err
	}
	status, message, err := r.Inbox.Put(packet.SenderAgentID,
		PacketFields{CapabilityID: packet.CapabilityID, QuoteCommitment: packet.QuoteCommitment}, frame)
	// A refusal of the frame itself or of the inbox bounds is final for
	// this packet (the sender's redelivery brings a new one); a failing
	// write may pass later.
	return status, message, err != nil && !errors.Is(err, ErrInboxRefused), err
}

// verifyRailPacket runs the receiver's checks on a decoded packet without
// storing it: this Agent at one end, the rail purpose and every signature
// and finalized-state check. transient reports a failure that may pass later.
func (r *Receiver) verifyRailPacket(ctx context.Context, packet agentpacket.Packet) (bool, error) {
	if r == nil || r.Resolver == nil || r.Verifier == nil || r.Inbox == nil ||
		!agentIDPattern.MatchString(r.LocalAgentID) {
		return true, errors.New("servicebridge: receiver is not configured")
	}
	// The lane verifies what it receives and, before journaling, what it
	// sends: one of the two ends is this Agent.
	if packet.RecipientAgentID != r.LocalAgentID && packet.SenderAgentID != r.LocalAgentID {
		return false, errors.New("servicebridge: the packet names another recipient")
	}
	if !isRailPayload(packet.Payload) {
		return false, errors.New("servicebridge: the packet does not carry a rail frame")
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	resolver := &recordingResolver{next: r.Resolver}
	if err := agentpacket.Verify(ctx, r.Verifier, resolver, &agentpacket.ReplayGuard{}, packet, now()); err != nil {
		return resolver.failed() || errors.Is(err, mldsa44.ErrUnavailable) || ctx.Err() != nil, err
	}
	return false, nil
}

// storeRailPacket writes the frame of a packet verifyRailPacket accepted to
// the durable inbox and notifies on a completed message.
func (r *Receiver) storeRailPacket(_ context.Context, raw []byte) (InboxStatus, *Message, bool, error) {
	if r == nil || r.Inbox == nil {
		return 0, nil, true, errors.New("servicebridge: receiver is not configured")
	}
	if len(raw) == 0 || len(raw) > maxPacketJSON {
		return 0, nil, false, errors.New("servicebridge: packet body is outside its bounds")
	}
	packet, err := agentpacket.DecodeJSON(raw)
	if err != nil || packet.RecipientAgentID != r.LocalAgentID || !isRailPayload(packet.Payload) {
		return 0, nil, false, errors.New("servicebridge: the stored packet is not a rail packet of this Agent")
	}
	frame, err := DecodeFrame(packet.Payload)
	if err != nil {
		return 0, nil, false, err
	}
	status, message, err := r.Inbox.Put(packet.SenderAgentID,
		PacketFields{CapabilityID: packet.CapabilityID, QuoteCommitment: packet.QuoteCommitment}, frame)
	if err != nil {
		return status, message, !errors.Is(err, ErrInboxRefused), err
	}
	if r.Notify != nil && status != InboxPartial && message != nil {
		r.Notify(status, *message)
	}
	return status, message, false, nil
}
