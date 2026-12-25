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
	config := &ssh.ServerConfig{
		ServerVersion: version,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			attempt(protocol.Login{
				Method:   protocol.PasswordLogin,
				User:     []byte(meta.User()),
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
			return nil, errRefused
		},
	}
	for _, key := range hostKeys {
		config.AddHostKey(key)
	}
	// This always ends in an error, because no login succeeds.
	_, _, _, _ = ssh.NewServerConn(conn, config)
}
