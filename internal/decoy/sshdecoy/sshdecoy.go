package sshdecoy

import (
	"errors"
	"net"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// version is what the decoy says it is. The library's own version would give it away.
const version = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"

// These are what that version of OpenSSH offers, in the same order. A scanner sees them before it logs in, so an
// algorithm that it doesn't have would give the decoy away. The library doesn't have all of them. What it misses is
// sntrup761x25519-sha512, diffie-hellman-group18-sha512, the MACs umac-64, umac-128 and hmac-sha1-etm, and compression.
var (
	keyExchanges = []string{
		ssh.KeyExchangeCurve25519, // The library adds its other name, curve25519-sha256@libssh.org.
		ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521,
		ssh.KeyExchangeDHGEXSHA256, ssh.KeyExchangeDH16SHA512, ssh.KeyExchangeDH14SHA256,
	}
	ciphers = []string{
		ssh.CipherChaCha20Poly1305, ssh.CipherAES128CTR, ssh.CipherAES192CTR, ssh.CipherAES256CTR,
		ssh.CipherAES128GCM, ssh.CipherAES256GCM,
	}
	macs = []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM, ssh.HMACSHA256, ssh.HMACSHA512, ssh.HMACSHA1}
	// keyLogins are the kinds of key that clients can log in with. ssh-rsa is the only one that OpenSSH doesn't have.
	// Without it, the library wouldn't show the decoy the RSA keys of old clients.
	keyLogins = []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
	}
)

var errRefused = errors.New("every login is refused")

// Listen opens the port on every address of the machine.
func Listen(port uint16) (*decoy.TCP, error) { return listen(port, hostKeys) }

func listen(port uint16, hostKeys func() ([]ssh.Signer, error)) (*decoy.TCP, error) {
	keys, err := hostKeys()
	if err != nil {
		return nil, err
	}
	return decoy.ListenTCP("ssh", port, func(c *decoy.Conn) { talk(c, keys, c.ReportLogin) })
}

// talk handles one connection. It calls attempt for every login the client tries, and returns once the client
// gives up or has tried too often. There's no way in: both callbacks always refuse, and nothing handles what
// would come after a login.
func talk(conn net.Conn, hostKeys []ssh.Signer, attempt func(protocol.Login)) {
	// This always ends in an error, because no login succeeds.
	_, _, _, _ = ssh.NewServerConn(conn, serverConfig(hostKeys, attempt))
}

func serverConfig(hostKeys []ssh.Signer, attempt func(protocol.Login)) *ssh.ServerConfig {
	reported := false // The key that the client is offering now has been reported.
	config := &ssh.ServerConfig{
		Config:                  ssh.Config{KeyExchanges: keyExchanges, Ciphers: ciphers, MACs: macs},
		PublicKeyAuthAlgorithms: keyLogins,
		ServerVersion:           version,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			attempt(protocol.Login{
				Method: protocol.PasswordLogin,
				User:   []byte(meta.User()),
				// Copied, because the library doesn't promise to leave it alone afterwards.
				Password: append([]byte{}, password...),
			})
			return nil, errRefused
		},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			attempt(protocol.Login{
				Method:    protocol.PublicKeyLogin,
				User:      []byte(meta.User()),
				PublicKey: key.Marshal(),
			})
			reported = true
			return nil, errRefused
		},
		// This is called after every attempt. The library refuses a key that it can't read, such as a DSA key, without
		// calling PublicKeyCallback. It doesn't say what the key was.
		AuthLogCallback: func(meta ssh.ConnMetadata, method string, err error) {
			if method == "publickey" && !reported && !errors.Is(err, errRefused) {
				attempt(protocol.Login{Method: protocol.PublicKeyLogin, User: []byte(meta.User()), PublicKey: []byte{}})
			}
			reported = false
		},
	}
	for _, key := range hostKeys {
		config.AddHostKey(key)
	}
	return config
}
