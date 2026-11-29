package servicebridge

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/tosnetwork/ai/protocol/pkg/agentpacket"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketseal"
)

func saturatingAdd(a, b uint64) uint64 {
	if a > ^uint64(0)-b {
		return ^uint64(0)
	}
	return a + b
}

// canonicalRelayURLs checks relay base URLs and returns them in the
// ascending byte order a key card and a hint require.
func canonicalRelayURLs(relays []string) ([]string, error) {
	if len(relays) == 0 || len(relays) > agentpacketseal.MaxRelays {
		return nil, fmt.Errorf("servicebridge: configure 1 to %d relay URLs", agentpacketseal.MaxRelays)
	}
	out := append([]string(nil), relays...)
	sort.Strings(out)
	for index, relay := range out {
		// No percent escape at all: the relay client refuses one even
		// where the URL parser would accept it.
		if err := agentpacketseal.CheckRelayURL(relay); err != nil || strings.Contains(relay, "%") ||
			numericHostIsNonCanonical(relay) {
			return nil, fmt.Errorf("servicebridge: relay URL %q is not a canonical base URL: https, or http only to "+
				"127.0.0.1, localhost or ::1; lowercase host; no user, query, fragment, escape or trailing slash",
				relay)
		}
		if index > 0 && out[index-1] == relay {
			return nil, fmt.Errorf("servicebridge: relay URL %q is configured twice", relay)
		}
	}
	return out, nil
}

// decodeOwnCard decodes a card packet of agentID without the finalized
// signature check, which needs chain state and is the preflight's.
func decodeOwnCard(agentID string, cardJSON []byte) (agentpacketseal.KeyCard, error) {
	packet, err := agentpacket.DecodeJSON(cardJSON)
	if err != nil || packet.SenderAgentID != agentID || packet.RecipientAgentID != agentpacketseal.KeyCardAudience ||
		packet.CapabilityID != agentpacketseal.KeyCardCapability || packet.QuoteCommitment != "" {
		return agentpacketseal.KeyCard{}, errors.New("the card is not a key card of this Agent")
	}
	card, err := agentpacketseal.DecodeKeyCard(packet.Payload)
	if err != nil {
		return agentpacketseal.KeyCard{}, errors.New("the card body is not a valid key card")
	}
	return card, nil
}

// numericHostIsNonCanonical reports a relay URL whose host is a numeric
// address in a non-canonical form.
func numericHostIsNonCanonical(relay string) bool {
	parsed, err := url.Parse(relay)
	return err != nil || nonCanonicalNumericHost(strings.ToLower(parsed.Hostname()))
}
