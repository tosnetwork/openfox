package servicebridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/tosnetwork/ai/protocol/pkg/agentcarrier"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacket"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketseal"
	"github.com/tosnetwork/ai/protocol/pkg/agenttransport"
	"github.com/tosnetwork/ai/protocol/pkg/mldsa44"
	"github.com/tosnetwork/ai/protocol/pkg/railwork"
)

// Layout of the rail state below a node's state directory. The V2 lane keeps
// its keys, outbox, routes, publications and credentials under relay/rail;
// the provider keeps only its delivery index and status beside it.
const (
	relayStateDir      = "relay"
	relayPeersDir      = "peers"
	railLaneDir        = "rail"
	railDeliveriesFile = "rail-deliveries.json"
	railLongCardFile   = "rail-long-card.json"
	relayStatusFile    = "status.json"
	// legacyRelayKeysDir is the V1 key directory. Its presence means the node
	// was provisioned for the retired relay protocol and must be re-provisioned.
	legacyRelayKeysDir = "keys"
	// railMaintainEvery paces own-card checks, hint publication and pruning.
	railMaintainEvery = time.Minute
	// railPublishEvery republishes the hint well inside its 6-hour lifetime.
	railPublishEvery = 30 * time.Minute
	// RelayPollInterval is the plain-listing interval of the rail lane.
	RelayPollInterval = agentcarrier.PollInterval
)

const railStatusSchema = "tos.service.rail-status.v2"

// ErrLegacyRelayState refuses a state directory that still holds V1 relay
// state: V2 does not migrate it.
var ErrLegacyRelayState = errors.New("servicebridge: the state directory holds retired V1 relay state; " +
	"re-provision the node with a fresh state directory, transport delegation and relays")

// OwnRelayKey is the lane's current own encryption card as the offer file,
// gateway card, results and acknowledgements carry it.
type OwnRelayKey struct {
	KeyID         [agentpacketseal.KeyIDSize]byte
	NotBeforeUnix uint64
	NotAfterUnix  uint64
	Relays        []string
	// CardJSON is the exact signed key card packet.
	CardJSON []byte
}

// contactIssuer issues the local Agent's contact grant for one peer and
// takes a peer's grant from a message the provider admitted.
type contactIssuer interface {
	IssueContact(ctx context.Context, peer string) (railwork.ContactGrant, error)
	AcceptContact(ctx context.Context, message Message, grant railwork.ContactGrant, card []byte) error
}

// ownCards supplies the local Agent's own card covering a Unix time.
type ownCards interface {
	Current(ctx context.Context, through uint64) (OwnRelayKey, error)
}

// RailCarrierConfig assembles a rail carrier.
type RailCarrierConfig struct {
	StateDir string
	AgentID  string
	// Relays are this node's own relay base URLs (2 to 4).
	Relays []string
	// Directories are the hint directories (at least 2).
	Directories []string
	// Delegation is the finalized transport delegation and TransportKey its
	// transport signing key.
	Delegation   []byte
	TransportKey ed25519.PrivateKey
	Verifier     *agenttransport.Verifier
	Signer       *PacketSigner
	Cards        *PeerCards
	Receiver     *Receiver
	Relay        func(string) (agentcarrier.Relay, error)
	Directory    func(string) (agentcarrier.Directory, error)
	// CardVerifier and CardResolver verify every key card against finalized
	// state, as the peer card store does.
	CardVerifier mldsa44.Verifier
	CardResolver agentpacket.AgentResolver
	Now          func() time.Time
	Report       func(string, error)
}

// railDelivery is one queued rail packet the carrier keeps carrying until
// its business deadline.
type railDelivery struct {
	Recipient string `json:"recipient"`
	Deadline  uint64 `json:"deadline"`
	State     string `json:"state"`
	Code      string `json:"code,omitempty"`
	Copies    int    `json:"copies"`
	Next      uint64 `json:"next_attempt"`
}

type railDeliveryIndex struct {
	Schema     string                  `json:"schema"`
	Deliveries map[string]railDelivery `json:"deliveries"`
}

const railDeliveryIndexSchema = "tos.service.rail-deliveries.v1"

// RailCarrier is a node's rail lane on agentcarrier V2: its own keys and
// cards, a journaled outbox carried in two copies until each packet's
// deadline, the poller, hint publication and contact credentials. It holds
// no wallet controller key; the transport key it holds signs credentials only.
type RailCarrier struct {
	Cards       *PeerCards
	config      RailCarrierConfig
	lane        *agentcarrier.Lane
	credentials *agentcarrier.CredentialManager
	routes      *agentcarrier.Resolver
	publisher   *agentcarrier.Publisher
	scheduler   *agentcarrier.Scheduler
	stateDir    string
	now         func() time.Time
	report      func(string, error)
	onRotate    func(context.Context, OwnRelayKey) error
	mu          sync.Mutex
	index       railDeliveryIndex
	wake        chan struct{}
	poll        agentcarrier.PollView
	publication agentcarrier.PublicationView
	lastPublish time.Time
	// completing holds the packet that completed each recent message, for
	// AcceptContact; completingOrder evicts the oldest first.
	completing      map[string][]byte
	completingOrder []string
}

// OpenRailCarrier opens the rail lane's owner-private state.
func OpenRailCarrier(ctx context.Context, config RailCarrierConfig) (carrier *RailCarrier, err error) {
	if config.Cards == nil || config.Receiver == nil || config.Directory == nil {
		return nil, errors.New("servicebridge: invalid rail carrier configuration")
	}
	carrier, err = openRailLane(ctx, config)
	if err != nil {
		return nil, err
	}
	defer func(opened *RailCarrier) {
		if err != nil {
			_ = opened.Close()
		}
	}(carrier)
	routing := agentcarrier.ResolverConfig{Directories: config.Directories, Directory: config.Directory}
	if carrier.routes, err = agentcarrier.OpenResolver(carrier.lane, routing); err != nil {
		return nil, err
	}
	if carrier.publisher, err = agentcarrier.OpenPublisher(
		carrier.lane,
		carrier.credentials,
		agentcarrier.PublicationConfig{
			Directories: config.Directories, Directory: config.Directory, PublishRailCard: true,
		},
	); err != nil {
		return nil, err
	}
	if carrier.scheduler, err = agentcarrier.OpenScheduler(carrier.lane, carrier.routes); err != nil {
		return nil, err
	}
	return carrier, nil
}

// openRailLane opens only the lane and its credential manager: enough for
// the own cards, as `offer` needs them while no node serves. Its packet
// handlers refuse everything; it is never polled.
func openRailLane(ctx context.Context, config RailCarrierConfig) (carrier *RailCarrier, err error) {
	if !cleanAbsolute(config.StateDir) || config.Signer == nil || config.Relay == nil || config.Verifier == nil ||
		config.CardVerifier == nil || config.CardResolver == nil || len(config.TransportKey) != ed25519.PrivateKeySize {
		return nil, errors.New("servicebridge: invalid rail carrier configuration")
	}
	delegation, err := agenttransport.DecodeDelegation(config.Delegation)
	if err != nil ||
		delegation.Purposes&(agenttransport.Relay|agenttransport.Hints) != agenttransport.Relay|agenttransport.Hints ||
		delegation.AgentID() != config.AgentID {
		return nil, errors.New(
			"servicebridge: the transport delegation is not a relay and hint delegation of this Agent",
		)
	}
	if len(config.Relays) < 2 || len(config.Directories) < 2 {
		return nil, errors.New("servicebridge: the rail lane needs at least two relays and two directories")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Report == nil {
		config.Report = func(string, error) {}
	}
	root := filepath.Join(config.StateDir, relayStateDir)
	if err = ensurePrivateDirectory(root); err != nil {
		return nil, err
	}
	if _, statErr := os.Lstat(filepath.Join(root, legacyRelayKeysDir)); statErr == nil {
		return nil, ErrLegacyRelayState
	}
	lane := filepath.Join(root, railLaneDir)
	if err = ensurePrivateDirectory(lane); err != nil {
		return nil, err
	}
	carrier = &RailCarrier{
		Cards: config.Cards, config: config, stateDir: config.StateDir, now: config.Now,
		report: config.Report, wake: make(chan struct{}, 1),
	}
	if err = carrier.loadIndex(); err != nil {
		return nil, err
	}
	laneConfig := agentcarrier.Config{
		StateDir: lane, AgentID: config.AgentID, Kind: agentcarrier.Rail, Relays: config.Relays,
		Delegation: config.Delegation, Verifier: config.Verifier, Relay: config.Relay, Now: config.Now,
		SignCard: config.Signer.signKeyCard, VerifyCard: carrier.verifyCard, VerifyPacket: carrier.verifyPacket,
		Store: carrier.storePacket, OutboxLimit: agentcarrier.MaxOutbox,
	}
	carrier.credentials, err = agentcarrier.OpenCredentialManager(
		ctx,
		laneConfig,
		config.TransportKey,
		carrier.admitContact,
	)
	if err != nil {
		return nil, singleWriter(err)
	}
	defer func(opened *RailCarrier) {
		if err != nil {
			_ = opened.Close()
		}
	}(carrier)
	laneConfig.Credentials = carrier.credentials
	if carrier.lane, err = agentcarrier.Open(ctx, laneConfig); err != nil {
		return nil, singleWriter(err)
	}
	return carrier, nil
}

// singleWriter adds the likely cause to a lane storage failure: each of the
// lane's stores is held under an exclusive lock by the serving node.
func singleWriter(err error) error {
	if errors.Is(err, agentcarrier.ErrStorage) {
		return fmt.Errorf("%w (the rail lane is single-writer: stop `serve` first if it runs)", err)
	}
	return err
}

// Close closes the lane and its routing stores.
func (c *RailCarrier) Close() error {
	if c == nil {
		return nil
	}
	var failures []error
	if c.scheduler != nil {
		failures = append(failures, c.scheduler.Close())
	}
	if c.publisher != nil {
		failures = append(failures, c.publisher.Close())
	}
	if c.routes != nil {
		failures = append(failures, c.routes.Close())
	}
	if c.lane != nil {
		failures = append(failures, c.lane.Close())
	}
	if c.credentials != nil {
		failures = append(failures, c.credentials.Close())
	}
	return errors.Join(failures...)
}

// SetRotationHook registers what every maintenance pass hands the current
// own card to (the offer file and the gateway card).
func (c *RailCarrier) SetRotationHook(hook func(context.Context, OwnRelayKey) error) {
	c.onRotate = hook
}

// Current returns an own card valid through the given Unix time (zero: the
// ordinary rotation window). It implements ownCards.
//
// A long cover (beyond the ordinary card lifetime, as the offer file asks
// for) reuses the last long card while it still runs at least
// railLongCoverFloor and verifies against finalized state, so that a cover
// recomputed from the clock every pass does not issue a card every pass.
func (c *RailCarrier) Current(ctx context.Context, through uint64) (OwnRelayKey, error) {
	now := c.now().Unix()
	if now <= 0 {
		return OwnRelayKey{}, errors.New("servicebridge: the clock is not set")
	}
	// A cover beyond the longest card a key card may name is clamped to it,
	// as before: the card then ends before the cover and a successor is
	// handed over in band.
	through = min(through, saturatingAdd(uint64(now), uint64(agentpacketseal.MaxKeyCardLifetime/time.Second)))
	long := through > saturatingAdd(uint64(now), uint64(agentcarrier.KeyLifetime/time.Second))
	if long {
		if key, ok := c.heldLongCard(ctx, uint64(now)); ok {
			return key, nil
		}
	}
	card, err := c.lane.CurrentCardThrough(ctx, through)
	if err != nil {
		return OwnRelayKey{}, err
	}
	key := OwnRelayKey{
		KeyID: card.Card.KeyID, NotBeforeUnix: card.Card.NotBeforeUnix,
		NotAfterUnix: card.Card.NotAfterUnix, Relays: append([]string(nil), card.Card.Relays...),
		CardJSON: bytes.Clone(card.Packet),
	}
	if long {
		if err := replaceSynced(c.longCardPath(), key.CardJSON); err != nil {
			return OwnRelayKey{}, err
		}
	}
	return key, nil
}

// railLongCoverFloor is how long the last long card must still run to be
// reused for another long cover.
const railLongCoverFloor = agentpacketseal.MaxKeyCardLifetime / 2

func (c *RailCarrier) longCardPath() string {
	return filepath.Join(c.stateDir, relayStateDir, railLongCardFile)
}

// heldLongCard is the last long card when it still qualifies: it runs at
// least railLongCoverFloor longer, names the configured relays and verifies
// against finalized state.
func (c *RailCarrier) heldLongCard(ctx context.Context, now uint64) (OwnRelayKey, bool) {
	raw, err := os.ReadFile(c.longCardPath())
	if err != nil || len(raw) == 0 || len(raw) > maxPacketJSON {
		return OwnRelayKey{}, false
	}
	_, card, err := c.verifyCard(ctx, raw, c.now())
	relays := append([]string(nil), c.config.Relays...)
	sort.Strings(relays)
	if err != nil || card.NotAfterUnix < saturatingAdd(now, uint64(railLongCoverFloor/time.Second)) ||
		!slices.Equal(card.Relays, relays) {
		return OwnRelayKey{}, false
	}
	return OwnRelayKey{
		KeyID: card.KeyID, NotBeforeUnix: card.NotBeforeUnix, NotAfterUnix: card.NotAfterUnix,
		Relays: append([]string(nil), card.Relays...), CardJSON: raw,
	}, true
}

// Reaches resolves a verified hint before a paid call. The resolver caches
// fresh routes; card relay lists never become a routing fallback.
func (c *RailCarrier) Reaches(ctx context.Context, recipient string) bool {
	relays, err := c.resolveRelayURLs(ctx, recipient)
	if err != nil {
		return false
	}
	for _, relay := range relays {
		if client, err := c.config.Relay(relay); err == nil && client != nil {
			return ctx.Err() == nil
		}
	}
	return false
}

func (c *RailCarrier) checkPaidRoute(ctx context.Context, recipient string) error {
	relays, err := c.resolveRelayURLs(ctx, recipient)
	if err != nil {
		return err
	}
	return c.lane.CheckRelayDescriptions(ctx, relays)
}

func (c *RailCarrier) resolveRelayURLs(ctx context.Context, recipient string) ([]string, error) {
	if c == nil || c.routes == nil || ctx == nil {
		return nil, ErrNoPacketRoute
	}
	call, cancel := context.WithTimeout(ctx, 2*agentcarrier.CallTimeout)
	defer cancel()
	route, err := c.routes.Resolve(call, recipient, c.contactRoute(call, recipient))
	if err != nil {
		return nil, err
	}
	record, err := agenttransport.DecodeHintRecord(route.HintRecord)
	if err != nil {
		return nil, err
	}
	return record.Hint.Relays, nil
}

// Send implements PacketTransport. The signed packet is journaled under its
// idempotency key before any relay sees it; a nil error means at least one
// relay accepted a copy. The carrier keeps two copies stored until the
// packet's deadline.
func (c *RailCarrier) Send(ctx context.Context, packet OutboundPacket) error {
	if c == nil || ctx == nil || !agentIDPattern.MatchString(packet.RecipientAgentID) || len(packet.JSON) == 0 ||
		packet.ExpiresAtUnix == 0 || !idempotencyKeyPattern.MatchString(packet.IdempotencyKey) {
		return errors.New("servicebridge: invalid rail packet send")
	}
	if err := c.track(packet.IdempotencyKey, packet.RecipientAgentID, packet.ExpiresAtUnix); err != nil {
		return err
	}
	if _, err := c.lane.Queue(ctx, packet.IdempotencyKey, packet.JSON, packet.ExpiresAtUnix); err != nil {
		return fmt.Errorf("servicebridge: journal the rail packet: %w", err)
	}
	view, err := c.advance(ctx, packet.IdempotencyKey)
	if err != nil {
		return fmt.Errorf("servicebridge: deliver the rail packet: %w", err)
	}
	if view.Copies == 0 && view.State != "complete" {
		c.signal()
		return fmt.Errorf("%w: no relay accepted the packet (%s)", ErrNoPacketRoute, view.Code)
	}
	return nil
}

// contactRoute is the out-of-band route of a recipient: its held verified
// card. Without one the resolver works by Agent ID through the directories.
func (c *RailCarrier) contactRoute(ctx context.Context, recipient string) agentcarrier.Route {
	card, err := c.Cards.Current(ctx, recipient)
	if err != nil || card == nil {
		return agentcarrier.Route{}
	}
	return agentcarrier.Route{CardPacket: bytes.Clone(card.JSON)}
}

func (c *RailCarrier) advance(ctx context.Context, id string) (agentcarrier.CarriageView, error) {
	c.mu.Lock()
	entry, ok := c.index.Deliveries[id]
	c.mu.Unlock()
	if !ok {
		return agentcarrier.CarriageView{}, errors.New("servicebridge: untracked rail delivery")
	}
	view, err := c.scheduler.Advance(ctx, id, c.contactRoute(ctx, entry.Recipient))
	if err != nil {
		return view, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry.State, entry.Code, entry.Copies, entry.Next = view.State, view.Code, view.Copies, view.NextAttempt
	c.index.Deliveries[id] = entry
	return view, c.saveIndexLocked()
}

// Run polls, carries the outbox, publishes the hint and maintains the own
// card until ctx ends.
func (c *RailCarrier) Run(ctx context.Context) error {
	if c == nil || ctx == nil {
		return errors.New("servicebridge: invalid rail carrier")
	}
	var lastMaintain time.Time
	for {
		now := c.now()
		if now.Sub(lastMaintain) >= railMaintainEvery || now.Before(lastMaintain) {
			lastMaintain = now
			if err := c.Maintain(ctx); err != nil {
				c.report("relay.maintain", err)
			}
		}
		if view, err := c.lane.Poll(ctx); err != nil {
			c.report("relay.poll", err)
		} else {
			c.mu.Lock()
			c.poll = view
			c.mu.Unlock()
		}
		if err := c.carry(ctx); err != nil {
			c.report("relay.carry", err)
		}
		if err := c.WriteStatus(); err != nil {
			c.report("relay.status", err)
		}
		timer := time.NewTimer(RelayPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-c.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// Maintain hands the current own card to the rotation hook, republishes the
// hint when due and prunes expired state.
func (c *RailCarrier) Maintain(ctx context.Context) error {
	var failures []error
	if c.onRotate != nil {
		now := c.now().Unix()
		if now <= 0 {
			return errors.New("servicebridge: the clock is not set")
		}
		key, err := c.Current(ctx, offerCardCover(uint64(now)))
		if err != nil {
			failures = append(failures, err)
		} else if err := c.onRotate(ctx, key); err != nil {
			failures = append(failures, err)
		}
	}
	if c.lastPublish.IsZero() || c.now().Sub(c.lastPublish) >= railPublishEvery || c.now().Before(c.lastPublish) {
		view, err := c.publisher.Publish(ctx)
		c.mu.Lock()
		c.publication = view
		c.mu.Unlock()
		if err != nil {
			failures = append(failures, fmt.Errorf("servicebridge: publish the rail hint: %w", err))
		} else {
			c.lastPublish = c.now()
		}
	}
	failures = append(failures, c.lane.Prune(ctx), c.scheduler.Prune(ctx), c.credentials.Prune(ctx), c.pruneIndex())
	return errors.Join(failures...)
}

// carry advances every tracked delivery whose next attempt is due.
func (c *RailCarrier) carry(ctx context.Context) error {
	now := uint64(max(c.now().Unix(), 0))
	c.mu.Lock()
	var due []string
	for id, entry := range c.index.Deliveries {
		if entry.State != "complete" && entry.State != "abandoned" && entry.Next <= now {
			due = append(due, id)
		}
	}
	c.mu.Unlock()
	sort.Strings(due)
	var failures []error
	for _, id := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := c.advance(ctx, id); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(failures...)
}

func (c *RailCarrier) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// IssueContact returns this node's contact grant for a peer, for a signed
// and sealed rail message to that peer only.
func (c *RailCarrier) IssueContact(ctx context.Context, peer string) (railwork.ContactGrant, error) {
	credential, err := c.credentials.IssueContact(withAdmittedPeer(ctx, peer), peer)
	if err != nil {
		return "", err
	}
	wire, seed, err := credential.ExportForSealedPacket()
	defer clear(seed)
	if err != nil {
		return "", err
	}
	return railwork.NewContactGrant(wire, seed), nil
}

type admittedPeerKey struct{}

func withAdmittedPeer(ctx context.Context, peer string) context.Context {
	return context.WithValue(ctx, admittedPeerKey{}, peer)
}

// admitContact admits a contact exchange only for the peer whose verified
// message is being handled; any other request is refused.
func (c *RailCarrier) admitContact(ctx context.Context, peer string) error {
	if admitted, ok := ctx.Value(admittedPeerKey{}).(string); ok && admitted == peer &&
		agentIDPattern.MatchString(peer) {
		return nil
	}
	return agentcarrier.ErrRefused
}

// verifyCard verifies a key card packet against finalized state.
func (c *RailCarrier) verifyCard(
	ctx context.Context,
	raw []byte,
	now time.Time,
) (agentpacketseal.RecipientKey, agentpacketseal.KeyCard, error) {
	packet, err := agentpacket.DecodeJSON(raw)
	if err != nil {
		return agentpacketseal.RecipientKey{}, agentpacketseal.KeyCard{}, agentcarrier.ErrRefused
	}
	resolver := &recordingResolver{next: c.config.CardResolver}
	key, card, err := agentpacketseal.VerifyKeyCard(ctx, c.config.CardVerifier, resolver, packet, now)
	if err != nil {
		if resolver.failed() || errors.Is(err, mldsa44.ErrUnavailable) || ctx.Err() != nil {
			return agentpacketseal.RecipientKey{}, agentpacketseal.KeyCard{}, err
		}
		return agentpacketseal.RecipientKey{}, agentpacketseal.KeyCard{}, agentcarrier.ErrRefused
	}
	return key, card, nil
}

// verifyPacket runs the receiver's checks; a permanent failure is ErrRefused.
func (c *RailCarrier) verifyPacket(ctx context.Context, packet agentpacket.Packet) error {
	transient, err := c.config.Receiver.verifyRailPacket(ctx, packet)
	if err == nil {
		return nil
	}
	if transient {
		return err
	}
	return agentcarrier.ErrRefused
}

// storePacket writes a verified packet's frame to the durable inbox. The
// packet that completes a message is remembered, in memory and bounded, so
// that a contact grant the message carries can be taken once the provider
// has admitted it (AcceptContact).
func (c *RailCarrier) storePacket(ctx context.Context, raw []byte) error {
	status, message, transient, err := c.config.Receiver.storeRailPacket(ctx, raw)
	if err != nil {
		if transient {
			return err
		}
		return agentcarrier.ErrRefused
	}
	if status != InboxPartial && message != nil {
		c.rememberCompleting(message.Key, raw)
	}
	return nil
}

// maxCompletingPackets bounds the completing packets kept for contact intake.
const maxCompletingPackets = 256

func (c *RailCarrier) rememberCompleting(key string, raw []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.completing == nil {
		c.completing = map[string][]byte{}
	}
	if _, held := c.completing[key]; !held {
		c.completingOrder = append(c.completingOrder, key)
	}
	c.completing[key] = bytes.Clone(raw)
	for len(c.completingOrder) > maxCompletingPackets {
		delete(c.completing, c.completingOrder[0])
		c.completingOrder = c.completingOrder[1:]
	}
}

// AcceptContact takes the contact grant of a message the provider admitted
// (a task the gate admitted, or an acknowledgement tied to a delivered
// result): the same point at which the peer's key card is taken. The
// credential manager verifies the completing packet again, admits only the
// message's sender, checks the grant's delegation against finalized state and
// its scope against the peer's verified card or hint before storing it. A
// message that arrived over a direct socket or before a restart has no
// remembered packet and its grant is skipped; a grant that does not verify
// has no effect on the work.
func (c *RailCarrier) AcceptContact(
	ctx context.Context,
	message Message,
	grant railwork.ContactGrant,
	card []byte,
) error {
	if grant == "" {
		return nil
	}
	c.mu.Lock()
	raw := c.completing[message.Key]
	c.mu.Unlock()
	if raw == nil {
		return nil
	}
	peer := message.SenderAgentID
	// A grant that is not the sender's own, does not decode or names a
	// delegation finalized state does not hold is refused before anything
	// about the peer is resolved or remembered.
	if err := c.precheckGrant(ctx, raw, peer, grant); err != nil {
		return err
	}
	if _, err := c.routes.Resolve(ctx, peer, agentcarrier.Route{CardPacket: card}); err != nil {
		return fmt.Errorf("servicebridge: resolve the contact grant's peer: %w", err)
	}
	return c.credentials.ReceiveContact(
		withAdmittedPeer(ctx, peer),
		raw,
		func(agentpacket.Packet) ([]byte, []byte, error) {
			return grant.Bytes()
		},
		c.routes,
	)
}

// precheckGrant runs the credential manager's own refusals that need no
// route: the completing packet verifies and is the peer's, the grant
// decodes to a credential of the peer's delegation, and that delegation is
// finalized for relay use and fresh, and the credential has not expired.
// Its scope against the peer's hint is checked by ReceiveContact once the
// route is known.
func (c *RailCarrier) precheckGrant(ctx context.Context, raw []byte, peer string, grant railwork.ContactGrant) error {
	packet, err := agentpacket.DecodeJSON(raw)
	if err != nil || packet.SenderAgentID != peer || packet.RecipientAgentID != c.config.AgentID {
		return agentcarrier.ErrRefused
	}
	if err = c.verifyPacket(ctx, packet); err != nil {
		return err
	}
	wire, seed, err := grant.Bytes()
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return agentcarrier.ErrRefused
	}
	if _, err = agentcarrier.NewCredential(wire, ed25519.NewKeyFromSeed(seed)); err != nil {
		return agentcarrier.ErrRefused
	}
	credential, err := agenttransport.DecodeCredential(wire)
	if err != nil {
		return agentcarrier.ErrRefused
	}
	delegation, err := credential.Delegation()
	if err != nil || delegation.AgentID() != peer {
		return agentcarrier.ErrRefused
	}
	delegationWire, err := credential.DelegationBytes()
	if err != nil {
		return agentcarrier.ErrRefused
	}
	_, fresh, err := c.config.Verifier.VerifyDelegationUntil(ctx, delegationWire, agenttransport.Relay)
	if err != nil {
		if errors.Is(err, agenttransport.ErrDelegationRevoked) {
			return agentcarrier.ErrRefused
		}
		return agentcarrier.ErrUnavailable
	}
	// The same expiry refusals ReceiveContact makes, on the lane's clock: a
	// delegation pass outside its freshness window, or a credential past
	// its NotAfter.
	now := c.now()
	if now.Unix() < 0 || !now.Before(fresh) {
		return agentcarrier.ErrRefused
	}
	until, err := credential.NotAfter()
	if err != nil || uint64(now.Unix()) >= until {
		return agentcarrier.ErrRefused
	}
	return nil
}

func (c *RailCarrier) indexPath() string {
	return filepath.Join(c.stateDir, relayStateDir, railDeliveriesFile)
}

func (c *RailCarrier) loadIndex() error {
	c.index = railDeliveryIndex{Schema: railDeliveryIndexSchema, Deliveries: map[string]railDelivery{}}
	err := readJSON(c.indexPath(), 4<<20, &c.index)
	if errors.Is(err, os.ErrNotExist) {
		c.index = railDeliveryIndex{Schema: railDeliveryIndexSchema, Deliveries: map[string]railDelivery{}}
		return nil
	}
	if err != nil || c.index.Schema != railDeliveryIndexSchema || c.index.Deliveries == nil ||
		len(c.index.Deliveries) > agentcarrier.MaxOutbox {
		return errors.New("servicebridge: the rail delivery index is unreadable")
	}
	return nil
}

func (c *RailCarrier) saveIndexLocked() error {
	encoded, err := json.Marshal(c.index)
	if err != nil {
		return errors.New("servicebridge: encode the rail delivery index")
	}
	return replaceSynced(c.indexPath(), encoded)
}

// track records a delivery before it is queued; a known id must keep its
// recipient and deadline.
func (c *RailCarrier) track(id, recipient string, deadline uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.index.Deliveries[id]; ok {
		if entry.Recipient != recipient || entry.Deadline != deadline {
			return fmt.Errorf("%w: the idempotency key names another delivery", agentcarrier.ErrConflict)
		}
		return nil
	}
	if len(c.index.Deliveries) >= agentcarrier.MaxOutbox {
		return agentcarrier.ErrCapacity
	}
	c.index.Deliveries[id] = railDelivery{Recipient: recipient, Deadline: deadline, State: "pending"}
	return c.saveIndexLocked()
}

// pruneIndex forgets deliveries past their deadline and key retention, as
// the lane prunes their journal records.
func (c *RailCarrier) pruneIndex() error {
	now := uint64(max(c.now().Unix(), 0))
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := false
	for id, entry := range c.index.Deliveries {
		if now >= saturatingAdd(entry.Deadline, uint64(agentcarrier.KeyRetention/time.Second)) {
			delete(c.index.Deliveries, id)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return c.saveIndexLocked()
}

// RailDeliveryView is one tracked delivery as status shows it.
type RailDeliveryView struct {
	ID        string `json:"id"`
	Recipient string `json:"recipient"`
	Deadline  uint64 `json:"deadline_unix"`
	State     string `json:"state"`
	Code      string `json:"code,omitempty"`
	Copies    int    `json:"copies"`
}

// RelayStatus is the rail carrier's state file, written by `serve` so that
// `status` reads it without opening the single-writer lane.
type RelayStatus struct {
	Schema      string        `json:"schema"`
	UpdatedUnix int64         `json:"updated_unix"`
	Relays      []string      `json:"relays"`
	Directories []string      `json:"directories"`
	Card        *RelayKeyView `json:"card,omitempty"`
	// CardJSON is the exact signed own card packet, for the preflight's
	// finalized check.
	CardJSON    []byte                       `json:"card_packet,omitempty"`
	Poll        agentcarrier.PollView        `json:"poll"`
	Publication agentcarrier.PublicationView `json:"publication"`
	Deliveries  []RailDeliveryView           `json:"deliveries"`
	PeerCards   []PeerCardView               `json:"peer_cards"`
}

// RelayKeyView is the own card as status shows it; it never carries a key.
type RelayKeyView struct {
	KeyID         string   `json:"key_id"`
	NotBeforeUnix uint64   `json:"not_before_unix"`
	NotAfterUnix  uint64   `json:"not_after_unix"`
	Relays        []string `json:"relays"`
}

// WriteStatus records the poll and publication results, the own card, the
// tracked deliveries and the peer cards.
func (c *RailCarrier) WriteStatus() error {
	status := RelayStatus{
		Schema: railStatusSchema, UpdatedUnix: c.now().Unix(),
		Relays: append([]string{}, c.config.Relays...), Directories: append([]string{}, c.config.Directories...),
		Deliveries: []RailDeliveryView{}, PeerCards: c.Cards.List(),
	}
	if key, err := c.Current(context.Background(), 0); err == nil {
		status.Card = &RelayKeyView{
			KeyID: agentpacketseal.KeyIDText(key.KeyID), NotBeforeUnix: key.NotBeforeUnix,
			NotAfterUnix: key.NotAfterUnix, Relays: key.Relays,
		}
		status.CardJSON = key.CardJSON
	}
	c.mu.Lock()
	status.Poll, status.Publication = c.poll, c.publication
	for id, entry := range c.index.Deliveries {
		status.Deliveries = append(status.Deliveries, RailDeliveryView{
			ID: id, Recipient: entry.Recipient,
			Deadline: entry.Deadline, State: entry.State, Code: entry.Code, Copies: entry.Copies,
		})
	}
	c.mu.Unlock()
	sort.Slice(status.Deliveries, func(i, j int) bool { return status.Deliveries[i].ID < status.Deliveries[j].ID })
	encoded, err := json.Marshal(status)
	if err != nil {
		return errors.New("servicebridge: encode the rail status")
	}
	return replaceSynced(filepath.Join(c.stateDir, relayStateDir, relayStatusFile), encoded)
}

// RelayDeliveryReport is what `status` shows of the rail carrier.
type RelayDeliveryReport struct {
	Configured []string     `json:"configured_relays"`
	Status     *RelayStatus `json:"carrier,omitempty"`
}

// ReadRelayDelivery reads the status `serve` wrote, without opening the lane.
func ReadRelayDelivery(stateDir string, configured []string) (*RelayDeliveryReport, error) {
	if !cleanAbsolute(stateDir) {
		return nil, errors.New("servicebridge: state_dir must be clean and absolute")
	}
	report := &RelayDeliveryReport{Configured: append([]string{}, configured...)}
	root := filepath.Join(stateDir, relayStateDir)
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return report, nil
	}
	if err := checkPrivateDirectory(root); err != nil {
		return nil, err
	}
	var status RelayStatus
	err := readJSON(filepath.Join(root, relayStatusFile), 4<<20, &status)
	if err == nil && status.Schema == railStatusSchema {
		report.Status = &status
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return report, nil
}
