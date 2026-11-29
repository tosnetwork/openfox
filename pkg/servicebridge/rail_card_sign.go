package servicebridge

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/tosnetwork/ai/protocol/pkg/agentpacket"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketseal"
)

// signKeyCard signs a key card packet: an ordinary Agent Packet to the
// all-zero audience, signed by the packet controller like every packet.
func (s *PacketSigner) signKeyCard(ctx context.Context, card agentpacketseal.KeyCard) ([]byte, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, errors.New("servicebridge: draw key card nonce")
	}
	s.mutex.Lock()
	now := uint64(s.now().Unix())
	if s.sequence < now<<16 {
		s.sequence = now << 16
	}
	s.sequence++
	sequence := s.sequence
	s.mutex.Unlock()
	packet, err := agentpacketseal.KeyCardPacket(s.AgentID, s.KeyID, sequence, nonce, now, card)
	if err != nil {
		return nil, err
	}
	signed, err := agentpacket.Sign(ctx, s.Signer, s.Controller, packet)
	if err != nil {
		return nil, err
	}
	return agentpacket.EncodeJSON(signed)
}
