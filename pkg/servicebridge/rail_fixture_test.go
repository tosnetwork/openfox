package servicebridge

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nativev1 "github.com/tosnetwork/ai/protocol/gen/tos/service/v1"
	"github.com/tosnetwork/ai/protocol/pkg/agentcarrier"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketrelay"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketseal"
	"github.com/tosnetwork/ai/protocol/pkg/agenttransport"
	"github.com/tosnetwork/ai/protocol/pkg/nativecore"
	"google.golang.org/protobuf/proto"
)

// relayClock is a settable clock shared by a test's nodes and relays.
// Every advance is announced to the hooks (the relays record their replay
// marks, as their background ticker would).
type relayClock struct {
	mutex sync.Mutex
	now   time.Time
	hooks []func(time.Time)
}

func newRelayClock() *relayClock { return &relayClock{now: time.Now().Truncate(time.Second)} }

func (c *relayClock) Now() time.Time {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.now
}

func (c *relayClock) Advance(by time.Duration) {
	c.mutex.Lock()
	c.now = c.now.Add(by)
	now, hooks := c.now, append(make([]func(time.Time), 0, len(c.hooks)), c.hooks...)
	c.mutex.Unlock()
	for _, hook := range hooks {
		hook(now)
	}
}

func (c *relayClock) onAdvance(hook func(time.Time)) {
	c.mutex.Lock()
	c.hooks = append(c.hooks, hook)
	c.mutex.Unlock()
}

// ownersMap stands in for the Capabilities' finalized owners.
type ownersMap map[string]string

func (o ownersMap) CapabilityOwner(_ context.Context, capabilityID string) (string, error) {
	owner, ok := o[capabilityID]
	if !ok {
		return "", fmt.Errorf("%w: no such Capability", ErrCardRefused)
	}
	return owner, nil
}

// switchableAgents resolves from a map that a test edits, and can be made
// to fail as an unavailable chain would.
type switchableAgents struct {
	mutex  sync.Mutex
	agents agentMap
	down   bool
}

func (s *switchableAgents) ResolveAgent(id string) (*nativev1.AgentStateV1, bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.down {
		return nil, false, errors.New("finalized state is unavailable")
	}
	state, ok := s.agents[id]
	return state, ok, nil
}

func (s *switchableAgents) revoke(id string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	state := agentState(id)
	state.Policy.Controllers[0].KeyId = packetKeys.KeyID("agent_" + strings.Repeat("99", 32))
	state.Policy.Controllers[0].Mldsa44PublicKey = packetKeys.PublicKey("agent_" + strings.Repeat("99", 32))
	s.agents[id] = state
}

const relayCapability = "cap_" + "33333333333333333333333333333333333333333333333333333333333333aa"

var relayThird = "agent_" + strings.Repeat("e5", 32)

func relayAgents() *switchableAgents {
	return &switchableAgents{agents: agentMap{
		testBuyer: agentState(testBuyer), testSeller: agentState(testSeller), relayThird: agentState(relayThird),
	}}
}

// railNetwork is the transport network identity of the test chain.
var railNetwork = &nativev1.NetworkDomain{
	NetworkId:       "tos:global-id:3",
	GenesisRootHash: "65735247a371030abe811aeac0afe357301ce90e161450d26f88b4beb5b4c366",
	GenesisFileHash: "c3860fe196a2a1b5e4e74a9cf9448624a353ce68a8c4c5f6413347586d688769",
}

// railRegistryCode is the Registry v2 code the transport verifier pins.
const railRegistryCode = nativecore.RegistryV2CodeHash

type railLocation string

func (l railLocation) Locate(string, string) (string, error) { return string(l), nil }

// transportChain stands in for the finalized transport delegations.
type transportChain struct {
	mutex sync.Mutex
	state map[string]agenttransport.Snapshot
	down  atomic.Bool
}

func (c *transportChain) ResolveFinalizedAgent(_ context.Context, id string) (agenttransport.Snapshot, error) {
	if c.down.Load() {
		return agenttransport.Snapshot{}, errors.New("finalized state is unavailable")
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	s, ok := c.state[id]
	if !ok {
		return agenttransport.Snapshot{}, nil
	}
	s.State = proto.Clone(s.State).(*nativev1.NativeStateV1)
	return s, nil
}

// transportIdentity is one Agent's finalized transport delegation and key.
type transportIdentity struct {
	delegation []byte
	key        ed25519.PrivateKey
}

// enroll finalizes a relay and hint delegation for the Agent's policy.
func (c *transportChain) enroll(t *testing.T, agent string, now time.Time) transportIdentity {
	t.Helper()
	seed := sha256.Sum256([]byte("transport " + agent))
	key := ed25519.NewKeyFromSeed(seed[:])
	policy := agentState(agent).GetPolicy()
	cell, err := nativecore.PolicyCell(policy)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := agentpacketseal.AgentDigest(agent)
	if err != nil {
		t.Fatal(err)
	}
	start := uint64(now.Unix())
	d := agenttransport.Delegation{
		AgentDigest: digest, Purposes: agenttransport.Relay | agenttransport.Hints,
		AuthorizationEpoch: 1, NotBefore: start - 60, NotAfter: start + 60*86400, MaxCredentialSeconds: 604800,
	}
	copy(d.PolicyHash[:], cell.Hash())
	copy(d.TransportKey[:], key[32:])
	wire, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(wire)
	epoch := uint64(1)
	state := &nativev1.NativeStateV1{
		Network:      proto.Clone(railNetwork).(*nativev1.NetworkDomain),
		TvmStateHash: "tvm-cell-sha256:" + strings.Repeat("04", 32),
		Reference: &nativev1.ChainReference{
			FinalizedCheckpoint: 10, Account: "0:test", ContractCodeHash: railRegistryCode,
			TransactionHash: "sha256:" + strings.Repeat("05", 32),
		},
		State: &nativev1.NativeStateV1_Agent{Agent: &nativev1.AgentStateV1{
			AgentId: agent, Policy: policy,
			EncodingVersion: nativecore.StateEncodingVersion, AuthorizationEpoch: epoch,
			DelegationAdmissions: []*nativev1.DelegationAdmissionV1{{
				Digest: "sha256:" + hex.EncodeToString(hash[:]), AdmissionEpoch: epoch,
			}},
		}},
	}
	c.mutex.Lock()
	if c.state == nil {
		c.state = map[string]agenttransport.Snapshot{}
	}
	c.state[agent] = agenttransport.Snapshot{
		State: state, CurrentEpoch: &epoch, EpochCheckpoint: 10,
		AdmissionEpochs: map[[32]byte]uint64{hash: 1},
	}
	c.mutex.Unlock()
	return transportIdentity{delegation: wire, key: key}
}

// v2Relay is one real V2 relay and hint directory behind TLS.
type v2Relay struct {
	URL    string
	server *httptest.Server
	store  *agentpacketrelay.V2Store
	dir    string
}

// railNet is a test network: a clock, the finalized Agents and transport
// delegations, and real V2 relays reached over TLS.
type railNet struct {
	t         *testing.T
	clock     *relayClock
	agents    *switchableAgents
	chain     *transportChain
	verifier  *agenttransport.Verifier
	relays    []*v2Relay
	transport http.RoundTripper
	mutex     sync.Mutex
	clients   map[string]*agentpacketrelay.V2Client
	// lanes records, per mailbox Agent, the lane of every entry a listing
	// returned through dialRecorded.
	lanes map[string][]string
}

func newRailNet(t *testing.T, relays int) *railNet {
	t.Helper()
	n := &railNet{
		t: t, clock: newRelayClock(), agents: relayAgents(), chain: &transportChain{},
		clients: map[string]*agentpacketrelay.V2Client{}, lanes: map[string][]string{},
	}
	var err error
	n.verifier, err = agenttransport.NewVerifier(agenttransport.Config{
		Network: railNetwork, ChainPolicy: agenttransport.ChainPolicy{
			RegistryCodeHashes: []string{railRegistryCode},
			Locator:            railLocation("0:test"),
		}, Clock: n.clock,
	}, n.chain)
	if err != nil {
		t.Fatal(err)
	}
	for range relays {
		n.relays = append(n.relays, n.startRelay())
	}
	return n
}

func (n *railNet) startRelay() *v2Relay {
	n.t.Helper()
	dir := filepath.Join(privateTempDir(n.t), "relay-store")
	store, err := agentpacketrelay.OpenV2Store(dir,
		agentpacketrelay.DefaultV2Limits(1024, 64<<20), n.clock.Now(), agentpacketrelay.V2OpenOptions{})
	if err != nil {
		n.t.Fatal(err)
	}
	var active atomic.Pointer[agentpacketrelay.V2Server]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := active.Load()
		if handler == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	n.t.Cleanup(func() {
		server.Close()
		if closeErr := store.Close(); closeErr != nil {
			n.t.Error(closeErr)
		}
	})
	handler, err := agentpacketrelay.NewV2Server(agentpacketrelay.V2ServerConfig{
		Store: store, URL: server.URL,
		Verifier: n.verifier, Now: n.clock.Now, Directory: true,
	})
	if err != nil {
		n.t.Fatal(err)
	}
	active.Store(handler)
	n.clock.onAdvance(func(now time.Time) {
		if err := store.Replay().Record(uint64(now.Unix())); err != nil {
			n.t.Error(err)
		}
	})
	if n.transport == nil {
		n.transport = server.Client().Transport
	}
	return &v2Relay{URL: server.URL, server: server, store: store, dir: dir}
}

// urls are the relays' base URLs in ascending byte order.
func (n *railNet) urls() []string {
	out := make([]string, 0, len(n.relays))
	for _, relay := range n.relays {
		out = append(out, relay.URL)
	}
	canonical, err := canonicalRelayURLs(out)
	if err != nil {
		n.t.Fatal(err)
	}
	return canonical
}

// dial is the relay dialer of every node: real V2 clients trusting the
// test certificate.
func (n *railNet) dial(base string) (*agentpacketrelay.V2Client, error) {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	if client, ok := n.clients[base]; ok {
		return client, nil
	}
	client, err := agentpacketrelay.NewV2Client(base, n.transport, n.clock.Now)
	if err != nil {
		return nil, err
	}
	n.clients[base] = client
	return client, nil
}

// recordingRelay is a real V2 client that notes the lane of every listed
// envelope.
type recordingRelay struct {
	*agentpacketrelay.V2Client
	net *railNet
}

func (r recordingRelay) note(agent string, entries []agentpacketrelay.V2MailboxEntry) {
	r.net.mutex.Lock()
	defer r.net.mutex.Unlock()
	for _, entry := range entries {
		r.net.lanes[agent] = append(r.net.lanes[agent], entry.Lane)
	}
}

func (r recordingRelay) List(ctx context.Context, agent string, credential []byte,
	holder ed25519.PrivateKey,
) ([]agentpacketrelay.V2MailboxEntry, error) {
	entries, err := r.V2Client.List(ctx, agent, credential, holder)
	r.note(agent, entries)
	return entries, err
}

func (r recordingRelay) ListWait(ctx context.Context, agent string, credential []byte, holder ed25519.PrivateKey,
	seconds int,
) ([]agentpacketrelay.V2MailboxEntry, error) {
	entries, err := r.V2Client.ListWait(ctx, agent, credential, holder, seconds)
	r.note(agent, entries)
	return entries, err
}

// dialRecorded dials a relay whose listings are recorded.
func (n *railNet) dialRecorded(base string) (agentcarrier.Relay, error) {
	client, err := n.dial(base)
	if err != nil {
		return nil, err
	}
	return recordingRelay{V2Client: client, net: n}, nil
}

// listedLanes is every lane a listing of the Agent's mailbox returned.
func (n *railNet) listedLanes(agent string) []string {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	return append([]string(nil), n.lanes[agent]...)
}

// relayTestNode is one rail node's relay half: its inbox and receiver,
// peer cards, V2 rail lane and courier.
type relayTestNode struct {
	t        *testing.T
	agent    string
	dir      string
	net      *railNet
	clock    *relayClock
	inbox    *Inbox
	receiver *Receiver
	cards    *PeerCards
	carrier  *RailCarrier
	courier  *Courier
	mutex    sync.Mutex
	reports  []string
	notified []InboxStatus
	// skew moves this node's own clock against the network's (relays,
	// finalized reads); zero keeps them equal.
	skew    atomic.Int64
	offline atomic.Bool
}

// now is the node's clock: the network clock plus its skew.
func (n *relayTestNode) now() time.Time {
	return n.clock.Now().Add(time.Duration(n.skew.Load()))
}

func newRelayTestNode(t *testing.T, net *railNet, agent string) *relayTestNode {
	t.Helper()
	return openRelayTestNode(t, privateTempDir(t), net, agent)
}

func openRelayTestNode(t *testing.T, dir string, net *railNet, agent string) *relayTestNode {
	t.Helper()
	node := &relayTestNode{t: t, agent: agent, dir: dir, net: net, clock: net.clock}
	net.agents.mutex.Lock()
	if _, known := net.agents.agents[agent]; !known {
		net.agents.agents[agent] = agentState(agent)
	}
	net.agents.mutex.Unlock()
	inbox, err := OpenInbox(filepath.Join(dir, "inbox"), 4, 8)
	if err != nil {
		t.Fatal(err)
	}
	node.inbox = inbox
	node.receiver = &Receiver{
		LocalAgentID: agent, Resolver: net.agents, Verifier: packetKeys, Inbox: inbox, Now: net.clock.Now,
		Notify: func(status InboxStatus, _ Message) {
			node.mutex.Lock()
			node.notified = append(node.notified, status)
			node.mutex.Unlock()
		},
	}
	if err = ensurePrivateDirectory(filepath.Join(dir, relayStateDir)); err != nil {
		t.Fatal(err)
	}
	node.cards, err = OpenPeerCards(filepath.Join(dir, relayStateDir, relayPeersDir), packetKeys, net.agents,
		ownersMap{relayCapability: testSeller}, net.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	node.cards.AllowLoopbackRelays(true)
	signer := testSigner(t, agent)
	signer.now = net.clock.Now
	identity := net.chain.enroll(t, agent, net.clock.Now())
	node.carrier, err = OpenRailCarrier(context.Background(), RailCarrierConfig{
		StateDir: dir, AgentID: agent, Relays: net.urls(), Directories: net.urls(),
		Delegation: identity.delegation, TransportKey: identity.key, Verifier: net.verifier, Signer: signer,
		Cards: node.cards, Receiver: node.receiver,
		Relay:        net.dialRecorded,
		Directory:    func(url string) (agentcarrier.Directory, error) { return net.dial(url) },
		CardVerifier: packetKeys, CardResolver: net.agents, Now: node.now,
		Report: func(stage string, err error) {
			node.mutex.Lock()
			node.reports = append(node.reports, stage+": "+err.Error())
			node.mutex.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.carrier.Close() })
	// serve publishes the node's hint as its first maintenance step; a peer
	// resolves the relays it deposits at from that hint.
	if _, err = node.carrier.publisher.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A serving node keeps its hint published (every 30 minutes); a test
	// that moves the clock gets the same by republishing at each advance.
	net.clock.onAdvance(func(time.Time) {
		if node.offline.Load() {
			return
		}
		if _, publishErr := node.carrier.publisher.Publish(context.Background()); publishErr != nil {
			node.mutex.Lock()
			node.reports = append(node.reports, "relay.publish: "+publishErr.Error())
			node.mutex.Unlock()
		}
	})
	node.courier, err = OpenCourier(filepath.Join(dir, "outbox"), signer, RoutedTransport{Relay: node.carrier})
	if err != nil {
		t.Fatal(err)
	}
	node.courier.now = net.clock.Now
	return node
}

// card is the node's current own card packet JSON.
func (n *relayTestNode) card() []byte {
	n.t.Helper()
	key, err := n.carrier.Current(context.Background(), 0)
	if err != nil {
		n.t.Fatal(err)
	}
	return key.CardJSON
}

// learn makes n know peer's current card, as a task or an offer would.
func (n *relayTestNode) learn(peer *relayTestNode) {
	n.t.Helper()
	if err := n.cards.Learn(context.Background(), peer.card(), peer.agent, ""); err != nil {
		n.t.Fatal(err)
	}
}

// poll runs one listing pass of the node's lane.
func (n *relayTestNode) poll() agentcarrier.PollView {
	n.t.Helper()
	view, err := n.carrier.lane.Poll(context.Background())
	if err != nil {
		n.t.Fatal(err)
	}
	return view
}

func (n *relayTestNode) pending() []Message {
	n.t.Helper()
	messages, err := n.inbox.Pending()
	if err != nil {
		n.t.Fatal(err)
	}
	return messages
}

func (n *relayTestNode) reportText() string {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	return strings.Join(n.reports, "\n")
}

func relayEnvelopeTo(recipient string) Envelope {
	envelope := testEnvelope()
	envelope.RecipientAgentID = recipient
	return envelope
}

// plaintextMarker is in every test message body, so its absence from the
// relays' bytes shows they never held the packet in clear.
const plaintextMarker = "relay-plaintext-marker-1f7c"

func markedBody(size int) []byte {
	body := make([]byte, size)
	for index := range body {
		body[index] = 'x'
	}
	copy(body, plaintextMarker)
	return body
}

// privateTempDir is a test directory of mode 0700 whatever the umask.
func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
