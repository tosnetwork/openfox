package servicebridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	nativev1 "github.com/tosnetwork/ai/protocol/gen/tos/service/v1"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacket"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketseal"
	"github.com/tosnetwork/ai/protocol/pkg/agenttransport"
	"github.com/tosnetwork/ai/protocol/pkg/mldsa44"
	"github.com/tosnetwork/ai/protocol/pkg/serviceactor"
)

// sessionAgents resolves Agents at one finalized checkpoint.
type sessionAgents struct {
	ctx     context.Context
	session serviceactor.Session
}

func (s sessionAgents) ResolveAgent(agentID string) (*nativev1.AgentStateV1, bool, error) {
	state, found, err := s.session.ResolveRegistry(s.ctx, agentID)
	if err != nil || !found {
		return nil, false, err
	}
	agent := state.GetAgent()
	if agent == nil || agent.GetAgentId() != agentID {
		return nil, false, errors.New("servicebridge: the registry object is not that Agent")
	}
	return agent, true, nil
}

// sessionOwners reads Capability owners at the same checkpoint.
type sessionOwners struct{ session serviceactor.Session }

func (s sessionOwners) CapabilityOwner(ctx context.Context, capabilityID string) (string, error) {
	state, found, err := s.session.ResolveRegistry(ctx, capabilityID)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errCardUnavailable, err)
	}
	capability := state.GetCapability()
	if !found || capability == nil || capability.GetTombstoned() ||
		!agentIDPattern.MatchString(capability.GetOwnerAgentId()) {
		return "", fmt.Errorf("%w: Capability %s has no finalized live owner", ErrCardRefused, capabilityID)
	}
	return capability.GetOwnerAgentId(), nil
}

// checkRelay checks the V2 rail lane: canonical relay and directory URLs,
// the transport delegation and seed files, reachable relays and
// directories, the own card `serve` last recorded (verified against
// finalized state) and the held peer cards. It writes nothing into state_dir,
// signs nothing and never opens the single-writer lane.
func (p *preflight) checkRelay() {
	if len(p.config.RelayURLs) == 0 {
		// No relay check is reported for a node without relays, so its
		// report is the same as before relays existed.
		return
	}
	relays, err := canonicalRelayURLs(p.config.RelayURLs)
	if err != nil {
		p.addf("relay.config", CheckFail, "%v", err)
		return
	}
	if !slices.Equal(relays, p.config.RelayURLs) {
		p.addf("relay.config", CheckFail, "relay_urls must be in ascending byte order, as the key card lists them")
		return
	}
	if len(relays) < 2 {
		p.addf("relay.config", CheckFail, "the V2 rail lane needs at least two relay_urls")
		return
	}
	directories := railDirectories(p.config)
	if canonical, canonicalErr := canonicalRelayURLs(directories); canonicalErr != nil || len(canonical) < 2 {
		p.addf("relay.config", CheckFail, "relay_directories must name at least two canonical V2 relay base URLs")
		return
	}
	p.addf("relay.config", CheckPass, "relays %s, directories %s (https, or http only on loopback)",
		strings.Join(relays, ", "), strings.Join(directories, ", "))
	p.checkTransportFiles()
	dial := p.checkRelayTrust(relays)
	if dial == nil {
		p.addf("relay.reachable", CheckFail, "not run: the relay trust anchor cannot be used")
	} else {
		p.checkRelayReachable(relays, directories, dial)
	}
	key := p.checkRelayKey(relays)
	if !p.requires("relay.card", "relay.key", "chain.finalized", "tosctl.pin") || key == nil {
		if key == nil && p.passed["relay.key"] {
			p.addf("relay.card", CheckUnknown, "not run: no own key card")
		}
		p.addf("relay.peers", CheckUnknown, "not run: the key card checks need finalized state and tosctl")
		return
	}
	verifier, err := p.env.PacketVerifier(p.config)
	if err != nil {
		p.addf("relay.card", CheckFail, "open the tosctl verifier: %v", err)
		return
	}
	agents := sessionAgents{ctx: p.ctx, session: p.session}
	packet, err := agentpacket.DecodeJSON(key.CardJSON)
	if err != nil {
		p.addf("relay.card", CheckFail, "the own key card does not decode")
	} else if _, _, err := agentpacketseal.VerifyKeyCard(p.ctx, verifier, agents, packet, p.env.Now()); err != nil {
		p.addf("relay.card", CheckFail, "the own key card does not verify against finalized checkpoint %d: %v; "+
			"a card signed by a controller no longer in the Agent's policy is unusable", p.session.Checkpoint(), err)
	} else {
		p.addf("relay.card", CheckPass, "the recorded own key card verifies against finalized checkpoint %d",
			p.session.Checkpoint())
	}
	p.checkPeerCards(verifier, agents)
}

// relayCAExpiryWarning is how close to its expiry a pinned certificate
// makes the trust check warn.
const relayCAExpiryWarning = 30 * 24 * time.Hour

// checkRelayTrust reports the trust anchor each relay is verified against
// and returns the dialer `serve` would use, or nil when a pinned CA file
// cannot be used: unreadable, changed since init, expired or not yet
// valid.
func (p *preflight) checkRelayTrust(relays []string) relayDialer {
	pinned, err := loadRelayCA(p.config)
	if err != nil {
		p.addf("relay.trust", CheckFail, "%v", err)
		return nil
	}
	now := p.env.Now()
	if pinned != nil {
		if err = pinned.checkValidAt(now); err != nil {
			p.addf("relay.trust", CheckFail, "%v; run init again with a current --relay-ca-file", err)
			return nil
		}
	}
	var lines []string
	for _, relay := range relays {
		switch relayTrustOf(p.config, relay) {
		case RelayTrustPinned:
			lines = append(lines, relay+": the pinned CA file only")
		case RelayTrustLoopback:
			lines = append(lines, relay+": plaintext loopback, no TLS")
		default:
			lines = append(lines, relay+": the system trust store")
		}
	}
	status, note := CheckPass, "relays named only by a peer's card use the system trust store"
	if pinned != nil {
		expiry := pinned.notAfter()
		note = fmt.Sprintf("pinned CA file %s (SHA-256 %s, %d certificates, valid until %s); %s", p.config.RelayCAFile,
			pinned.sha256, len(pinned.certificates), expiry.UTC().Format(time.RFC3339), note)
		if expiry.Sub(now) < relayCAExpiryWarning {
			status, note = CheckWarn, note+"; a pinned certificate expires within 30 days"
		}
	}
	p.addf("relay.trust", status, "%s; %s", strings.Join(lines, "; "), note)
	if p.env.RelayDial != nil {
		return p.env.RelayDial
	}
	dial, err := relayDialerFor(p.config, p.env.Now)
	if err != nil {
		// The file changed between the two reads; relay.reachable says so.
		return nil
	}
	return dial
}

// checkTransportFiles checks the transport delegation and seed files: owner
// private, of the exact size, a relay and hint delegation of this Agent. The
// delegation's finalized check is `serve`'s, at lane open.
func (p *preflight) checkTransportFiles() {
	raw, err := readTransportFile(p.config.TransportDelegationFile, agenttransport.DelegationSize)
	if err != nil {
		p.addf("relay.transport", CheckFail, "transport_delegation_file: %v", err)
		return
	}
	delegation, err := agenttransport.DecodeDelegation(raw)
	if err != nil || delegation.AgentID() != p.config.AgentID ||
		delegation.Purposes&(agenttransport.Relay|agenttransport.Hints) != agenttransport.Relay|agenttransport.Hints {
		p.addf("relay.transport", CheckFail, "transport_delegation_file is not a relay and hint delegation of %s",
			p.config.AgentID)
		return
	}
	seed, err := readTransportFile(p.config.TransportSeedFile, ed25519.SeedSize)
	if err != nil {
		p.addf("relay.transport", CheckFail, "transport_seed_file: %v", err)
		return
	}
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	clear(seed)
	if !bytes.Equal(public, delegation.TransportKey[:]) {
		p.addf("relay.transport", CheckFail, "transport_seed_file is not the key transport_delegation_file delegates")
		return
	}
	now := uint64(max(p.env.Now().Unix(), 0))
	if now < delegation.NotBefore {
		p.addf("relay.transport", CheckFail, "the transport delegation is not valid until %s",
			time.Unix(int64(delegation.NotBefore), 0).UTC().Format(time.RFC3339))
		return
	}
	if now >= delegation.NotAfter {
		p.addf("relay.transport", CheckFail, "the transport delegation expired at %s; issue a new one",
			time.Unix(int64(delegation.NotAfter), 0).UTC().Format(time.RFC3339))
		return
	}
	p.addf("relay.transport", CheckPass, "transport delegation for relay and hints, valid until %s",
		time.Unix(int64(delegation.NotAfter), 0).UTC().Format(time.RFC3339))
}

func (p *preflight) checkRelayReachable(relays, directories []string, dial relayDialer) {
	reached := 0
	var lines []string
	all := append([]string(nil), relays...)
	for _, directory := range directories {
		if !slices.Contains(all, directory) {
			all = append(all, directory)
		}
	}
	for _, relay := range all {
		client, err := dial(relay)
		if err != nil {
			lines = append(lines, relay+": the URL cannot be used")
			continue
		}
		ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
		description, describeErr := client.Describe(ctx)
		cancel()
		wantDirectory := slices.Contains(directories, relay)
		switch {
		case describeErr != nil:
			lines = append(lines, relay+": unreachable or not a V2 relay")
		case wantDirectory && !description.Directory:
			lines = append(lines, relay+": not a hint directory")
		default:
			reached++
			lines = append(lines, fmt.Sprintf("%s: reachable, envelopes up to %d bytes kept up to %d s",
				relay, description.MaxEnvelopeBytes, description.MaxTTLSeconds))
		}
	}
	status := CheckPass
	switch {
	case reached == 0:
		status = CheckFail
	case reached < len(all):
		status = CheckWarn
	}
	p.addf("relay.reachable", status, "%s", strings.Join(lines, "; "))
}

// checkRelayKey reads the own card `serve` last recorded in the rail status,
// without opening the lane, and returns it when it is valid now for the
// configured relays.
func (p *preflight) checkRelayKey(relays []string) *OwnRelayKey {
	report, err := ReadRelayDelivery(p.config.StateDir, relays)
	if err != nil {
		p.addf("relay.key", CheckFail, "%v", err)
		return nil
	}
	if report.Status == nil || report.Status.Card == nil {
		p.addf(
			"relay.key",
			CheckWarn,
			"`serve` has not recorded an own key card yet; it issues one when the lane opens",
		)
		return nil
	}
	now := uint64(max(p.env.Now().Unix(), 0))
	card := report.Status.Card
	if card.NotBeforeUnix > now || now >= card.NotAfterUnix || !slices.Equal(card.Relays, relays) {
		p.addf("relay.key", CheckWarn, "the recorded own key card %s is not valid now for the configured relays; "+
			"`serve` issues a successor", card.KeyID)
		return nil
	}
	p.addf("relay.key", CheckPass, "own key %s is valid until %s; serve rotates it before expiry", card.KeyID,
		time.Unix(int64(card.NotAfterUnix), 0).UTC().Format(time.RFC3339))
	return &OwnRelayKey{
		NotBeforeUnix: card.NotBeforeUnix, NotAfterUnix: card.NotAfterUnix, Relays: card.Relays,
		CardJSON: report.Status.CardJSON,
	}
}

// checkPeerCards verifies every held peer card at the preflight's
// checkpoint, without dropping any.
func (p *preflight) checkPeerCards(verifier mldsa44.Verifier, agents agentpacket.AgentResolver) {
	directory := filepath.Join(p.config.StateDir, relayStateDir, relayPeersDir)
	held, err := readPeerCards(directory)
	if err != nil {
		p.addf("relay.peers", CheckFail, "%v", err)
		return
	}
	if len(held) == 0 {
		p.addf("relay.peers", CheckPass, "no peer key card is held yet; a buyer takes one from an offer file, a "+
			"provider from a task")
		return
	}
	checker := &PeerCards{
		verifier: verifier, agents: agents, owners: sessionOwners{session: p.session},
		now: p.env.Now, loopback: ownRelaysOnLoopback(p.config.RelayURLs),
	}
	status := CheckPass
	var lines []string
	for _, card := range held {
		name := card.AgentID + " " + agentpacketseal.KeyIDText(card.Key.KeyID)
		err := checker.verify(p.ctx, card)
		switch {
		case err == nil:
			lines = append(lines, name+": verifies")
		case errors.Is(err, errCardUnavailable):
			status = CheckFail
			lines = append(lines, name+": cannot be checked now")
		default:
			if status == CheckPass {
				status = CheckWarn
			}
			lines = append(lines, name+": refused (expired or revoked); it is dropped at its next use")
		}
	}
	sort.Strings(lines)
	p.addf("relay.peers", status, "%s", strings.Join(lines, "; "))
}
