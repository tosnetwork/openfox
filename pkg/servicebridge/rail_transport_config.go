package servicebridge

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	nativev1 "github.com/tosnetwork/ai/protocol/gen/tos/service/v1"
	"github.com/tosnetwork/ai/protocol/pkg/agenttransport"
	"github.com/tosnetwork/ai/protocol/pkg/nativecore"
	"github.com/tosnetwork/ai/protocol/pkg/toschain"
)

// transportLocator adapts the Native Registry locator to the transport
// verifier's chain policy.
type transportLocator struct{ *nativecore.Locator }

func (l transportLocator) Locate(hash, agent string) (string, error) {
	if hash != l.CodeHash {
		return "", errors.New("unexpected registry code hash")
	}
	identity, err := l.Locator.Locate(agent)
	return identity.Address, err
}

// openTransportVerifier builds the finalized transport delegation verifier of
// a node: the configured Native Registry v2, read by strict majority, whose
// finalized delegation admissions carry their authorization epochs.
func openTransportVerifier(
	config NodeConfig,
	network *nativev1.NetworkDomain,
	now func() time.Time,
) (*agenttransport.Verifier, error) {
	if config.RegistryCodeHash != nativecore.RegistryV2CodeHash {
		return nil, errors.New("servicebridge: the V2 rail lane requires the Registry v2 code hash")
	}
	chain, err := newChainAdapter(config, now)
	if err != nil {
		return nil, err
	}
	code, err := os.ReadFile(config.RegistryCodeBOC)
	if err != nil || len(code) == 0 || len(code) > 1<<20 {
		return nil, errors.New("servicebridge: read the Native Registry code BOC")
	}
	locator, err := nativecore.NewLocator(
		network,
		0,
		strings.Join(strings.Fields(string(code)), ""),
		config.RegistryCodeHash,
	)
	if err != nil {
		return nil, err
	}
	registry, err := toschain.NewSimplifiedNativeResolver(chain, locator,
		filepath.Join(config.StateDir, relayStateDir, "transport-registry.checkpoint"))
	if err != nil {
		return nil, err
	}
	transportNetwork := &nativev1.NetworkDomain{
		NetworkId:       network.GetNetworkId(),
		GenesisRootHash: strings.TrimPrefix(network.GetGenesisRootHash(), "sha256:"),
		GenesisFileHash: strings.TrimPrefix(network.GetGenesisFileHash(), "sha256:"),
	}
	resolver, err := agenttransport.NewRegistryResolver(transportNetwork, registry)
	if err != nil {
		return nil, err
	}
	return agenttransport.NewVerifier(agenttransport.Config{
		Network: transportNetwork,
		ChainPolicy: agenttransport.ChainPolicy{
			RegistryCodeHashes: []string{nativecore.RegistryV2CodeHash},
			Locator:            transportLocator{locator},
		},
	}, resolver)
}

// readTransportFile reads owner-private transport material of an exact size:
// a regular file of mode 0600 owned by this user, not replaced while read.
func readTransportFile(path string, size int) ([]byte, error) {
	const invalid = "transport material must be an owner-private regular file of the required size"
	if !cleanAbsolute(path) {
		return nil, errors.New(invalid)
	}
	before, err := os.Lstat(path)
	if err != nil || !privateTransportFile(before, size) {
		return nil, errors.New(invalid)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New(invalid)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !privateTransportFile(after, size) {
		return nil, errors.New(invalid)
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(size)+1))
	if err != nil || len(raw) != size {
		clear(raw)
		return nil, errors.New(invalid)
	}
	return raw, nil
}

func privateTransportFile(info os.FileInfo, size int) bool {
	owned, err := ownedByCurrentUser(info)
	return info.Mode().IsRegular() && info.Mode().Perm() == 0o600 && info.Size() == int64(size) &&
		err == nil && owned
}
