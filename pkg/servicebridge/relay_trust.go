package servicebridge

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tosnetwork/ai/protocol/pkg/agentcarrier"
	"github.com/tosnetwork/ai/protocol/pkg/agentpacketrelay"
)

// Relay trust anchor bounds.
const (
	// relayCAFilePrefix names the owner-only copy of the pinned relay
	// certificate authorities in state_dir/relay, followed by its SHA-256.
	relayCAFilePrefix = "relay-ca-"
	// maxRelayCABytes bounds the CA file `init --relay-ca-file` reads.
	maxRelayCABytes = 1 << 20
	// maxRelayCACertificates bounds the certificates one CA file holds.
	maxRelayCACertificates = 32
)

// Relay trust anchors a relay connection verifies against.
const (
	// RelayTrustPinned is the CA file `init --relay-ca-file` pinned: the
	// system trust store is not used for that relay.
	RelayTrustPinned = "pinned_ca_file"
	// RelayTrustSystem is the system trust store (SSL_CERT_FILE and
	// SSL_CERT_DIR included).
	RelayTrustSystem = "system_roots"
	// RelayTrustLoopback is plaintext http to a loopback host: no TLS.
	RelayTrustLoopback = "loopback_plaintext"
)

var relayCAFilePattern = regexp.MustCompile(`^relay-ca-[0-9a-f]{64}\.pem$`)

// errRelayCAExpired reports a pinned certificate outside its validity.
var errRelayCAExpired = errors.New("servicebridge: a certificate of the relay CA file is expired or not yet valid")

// relayCA is a parsed relay CA file.
type relayCA struct {
	sha256       string
	certificates []*x509.Certificate
	pool         *x509.CertPool
}

// notAfter is the earliest expiry of the file's certificates.
func (c *relayCA) notAfter() time.Time {
	var earliest time.Time
	for _, certificate := range c.certificates {
		if earliest.IsZero() || certificate.NotAfter.Before(earliest) {
			earliest = certificate.NotAfter
		}
	}
	return earliest
}

// checkValidAt requires every certificate to be valid at now.
func (c *relayCA) checkValidAt(now time.Time) error {
	for _, certificate := range c.certificates {
		if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
			return fmt.Errorf("%w (%s, valid %s to %s)", errRelayCAExpired, certificate.Subject.CommonName,
				certificate.NotBefore.UTC().Format(time.RFC3339), certificate.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// parseRelayCA decodes a file of one or more PEM certificates and nothing
// else: a private key, any other PEM block, PEM headers or text outside
// the blocks are refused, so a mistaken file is never copied into state.
func parseRelayCA(data []byte) (*relayCA, error) {
	if len(data) == 0 || len(data) > maxRelayCABytes {
		return nil, fmt.Errorf("servicebridge: the relay CA file must hold 1 to %d bytes", maxRelayCABytes)
	}
	digest := sha256.Sum256(data)
	parsed := &relayCA{sha256: hex.EncodeToString(digest[:]), pool: x509.NewCertPool()}
	rest := bytes.TrimLeft(data, " \t\r\n")
	for len(rest) > 0 {
		// pem.Decode skips text before a block; the file may hold none.
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("servicebridge: the relay CA file holds data outside PEM certificate blocks")
		}
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("servicebridge: the relay CA file does not decode as PEM")
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("servicebridge: the relay CA file may hold only PEM CERTIFICATE blocks (a " +
				"private key or any other block is refused)")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("servicebridge: a certificate of the relay CA file does not parse")
		}
		if len(parsed.certificates) == maxRelayCACertificates {
			return nil, fmt.Errorf("servicebridge: the relay CA file holds more than %d certificates",
				maxRelayCACertificates)
		}
		parsed.certificates = append(parsed.certificates, certificate)
		parsed.pool.AddCert(certificate)
		rest = bytes.TrimLeft(remaining, " \t\r\n")
	}
	if len(parsed.certificates) == 0 {
		return nil, errors.New("servicebridge: the relay CA file holds no PEM certificate")
	}
	return parsed, nil
}

// readRelayCASource reads the owner's CA file for `init`: a regular file,
// bounded, with certificates that are valid now.
func readRelayCASource(path string, now time.Time) ([]byte, *relayCA, error) {
	if !cleanAbsolute(path) {
		return nil, nil, errors.New("servicebridge: --relay-ca-file must be an absolute clean path")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRelayCABytes {
		return nil, nil, fmt.Errorf("servicebridge: the relay CA file is not a readable regular file of at most %d "+
			"bytes", maxRelayCABytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, errors.New("servicebridge: read the relay CA file")
	}
	parsed, err := parseRelayCA(data)
	if err != nil {
		return nil, nil, err
	}
	if err = parsed.checkValidAt(now); err != nil {
		return nil, nil, err
	}
	return data, parsed, nil
}

// initRelayCA is the relay trust decision of one `init` run: data to copy
// into state (a new pin), or the path of the pin kept from an earlier
// run, or nothing (system trust store).
type initRelayCA struct {
	data         []byte
	path         string
	sha256       string
	certificates int
}

// chooseRelayCA decides the pin of an `init` run. A new --relay-ca-file
// replaces the pin; --relay-system-roots drops it; a run naming neither
// keeps the pin of the existing configuration, which must still read back
// with its recorded digest. A pin needs at least one https relay of this
// node: plaintext loopback relays have no certificate to verify.
func chooseRelayCA(in InitInput, existing *NodeConfig, relays []string, now time.Time) (initRelayCA, error) {
	var chosen initRelayCA
	switch {
	case in.RelaySystemRoots:
		return chosen, nil
	case in.RelayCAFile != "":
		data, parsed, err := readRelayCASource(in.RelayCAFile, now)
		if err != nil {
			return chosen, err
		}
		chosen = initRelayCA{data: data, sha256: parsed.sha256, certificates: len(parsed.certificates)}
	case existing != nil && existing.RelayCAFile != "":
		if existing.StateDir != in.StateDir ||
			existing.RelayCAFile != relayCAPath(in.StateDir, existing.RelayCASHA256) {
			return chosen, errors.New("servicebridge: the existing rail configuration pins a relay CA file of " +
				"another state directory; pass --relay-ca-file again, or --relay-system-roots")
		}
		parsed, err := loadRelayCA(*existing)
		if err != nil {
			return chosen, err
		}
		chosen = initRelayCA{path: existing.RelayCAFile, sha256: parsed.sha256, certificates: len(parsed.certificates)}
	default:
		return chosen, nil
	}
	if !slices.ContainsFunc(relays, func(relay string) bool { return strings.HasPrefix(relay, "https://") }) {
		return initRelayCA{}, errors.New("servicebridge: a relay CA file needs at least one https --relay-url: " +
			"plaintext loopback relays have no certificate to verify")
	}
	return chosen, nil
}

// relayCAPath is where `init` keeps the pinned CA file of a digest. The
// name is content-addressed, so a new pin never overwrites the file the
// current configuration names: the file is written first, the
// configuration naming it is committed next, and only then is the earlier
// file removed. A crash or a failed configuration write at any point leaves
// a configuration whose recorded file still matches its digest.
func relayCAPath(stateDir, digest string) string {
	return filepath.Join(stateDir, relayStateDir, relayCAFilePrefix+digest+".pem")
}

// installRelayCA copies the CA file into the owner-only relay state
// directory, atomically, under its digest's name.
func installRelayCA(stateDir string, data []byte) (string, error) {
	if err := ensurePrivateDirectory(filepath.Join(stateDir, relayStateDir)); err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	path := relayCAPath(stateDir, hex.EncodeToString(digest[:]))
	if err := replaceSynced(path, data); err != nil {
		return "", err
	}
	return path, nil
}

// removeStaleRelayCAs removes every pinned CA file in the relay state
// directory except keep (none when keep is empty), once the configuration
// that no longer names them is committed.
func removeStaleRelayCAs(stateDir, keep string) error {
	directory := filepath.Join(stateDir, relayStateDir)
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("servicebridge: read the relay state directory")
	}
	removed := false
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		if !relayCAFilePattern.MatchString(entry.Name()) || path == keep {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("servicebridge: remove an earlier pinned relay CA file")
		}
		removed = true
	}
	if !removed {
		return nil
	}
	return syncDirectory(directory)
}

// loadRelayCA reads the pinned CA file of a configuration: nil without
// one. A configured pin that cannot be read, or whose digest differs from
// the one `init` recorded, is an error and never falls back to the system
// trust store. Validity is not checked here: an expired anchor fails the
// TLS handshake, and preflight reports it.
func loadRelayCA(config NodeConfig) (*relayCA, error) {
	if config.RelayCAFile == "" && config.RelayCASHA256 == "" {
		return nil, nil
	}
	if !cleanAbsolute(config.RelayCAFile) || !hex64Pattern.MatchString(config.RelayCASHA256) {
		return nil, errors.New("servicebridge: relay_ca_file must be an absolute clean path with its relay_ca_sha256")
	}
	data, err := readPrivateFile(config.RelayCAFile, maxRelayCABytes)
	if err != nil {
		return nil, errors.New("servicebridge: the pinned relay CA file cannot be read as an owner-only file; run " +
			"init again with --relay-ca-file")
	}
	parsed, err := parseRelayCA(data)
	if err != nil {
		return nil, err
	}
	if parsed.sha256 != config.RelayCASHA256 {
		return nil, errors.New("servicebridge: the pinned relay CA file changed since init recorded it; run init " +
			"again with --relay-ca-file")
	}
	return parsed, nil
}

// relayTrustOf names the trust anchor a connection to base uses: the
// pinned CA file for this node's own https relays when one is pinned, the
// system trust store for every other https relay (a relay only a peer's
// card names), and none for loopback http.
func relayTrustOf(config NodeConfig, base string) string {
	switch {
	case strings.HasPrefix(base, "http://"):
		return RelayTrustLoopback
	case config.RelayCAFile != "" && slices.Contains(ownRelayURLs(config), base):
		return RelayTrustPinned
	default:
		return RelayTrustSystem
	}
}

// ownRelayURLs is every relay this node's own cards and hints name, and the
// directories it reads hints from. The pinned CA file applies to all of them.
func ownRelayURLs(config NodeConfig) []string {
	own := append([]string(nil), config.RelayURLs...)
	for _, directory := range config.RelayDirectories {
		if !slices.Contains(own, directory) {
			own = append(own, directory)
		}
	}
	return own
}

// relayDialer opens the V2 relay client of one base URL.
type relayDialer func(base string) (*agentpacketrelay.V2Client, error)

// relayDialerFor opens the V2 relay clients of a configuration, one per base
// URL. With a pinned CA file, this node's own https relays and directories
// verify their certificates against that file only; the system trust store
// is not consulted for them. Every other relay uses the default transport.
// No client follows redirects or consults a proxy environment.
func relayDialerFor(config NodeConfig, now func() time.Time) (relayDialer, error) {
	pinned, err := loadRelayCA(config)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	own := ownRelayURLs(config)
	systemTransport := relayHTTPTransport(nil)
	var pinnedTransport http.RoundTripper
	if pinned != nil {
		pinnedTransport = relayHTTPTransport(pinned.pool)
	}
	var mutex sync.Mutex
	// Keep a bounded FIFO of clients. Both trust profiles share their own
	// bounded connection pool, so eviction needs no per-client cleanup.
	var order [64]string
	next := 0
	clients := make(map[string]*agentpacketrelay.V2Client, len(order))
	return func(base string) (*agentpacketrelay.V2Client, error) {
		if loopbackRelay(base) && !ownRelaysOnLoopback(config.RelayURLs) {
			return nil, errors.New("servicebridge: peer loopback relays require an explicitly local relay deployment")
		}
		mutex.Lock()
		defer mutex.Unlock()
		if client, ok := clients[base]; ok {
			return client, nil
		}
		var transport http.RoundTripper = systemTransport
		if pinnedTransport != nil && slices.Contains(own, base) && strings.HasPrefix(base, "https://") {
			transport = pinnedTransport
		}
		client, err := agentpacketrelay.NewV2Client(base, transport, now)
		if err != nil {
			return nil, errors.New("servicebridge: the relay URL is not a canonical https (or loopback http) base URL")
		}
		delete(clients, order[next])
		order[next] = base
		next = (next + 1) % len(order)
		clients[base] = client
		return client, nil
	}, nil
}

// relayHTTPTransport uses system roots when roots is nil. Both trust
// profiles connect directly and require TLS 1.2 or newer for HTTPS.
func relayHTTPTransport(roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  agentcarrier.CallTimeout,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		ForceAttemptHTTP2:      true,
	}
}
