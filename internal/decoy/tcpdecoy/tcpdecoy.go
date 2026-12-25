package tcpdecoy

import (
	"io"

	"github.com/busybody-dev/agent/internal/decoy"
)

// Listen opens the port on every address of the machine.
func Listen(port uint16) (*decoy.TCP, error) { return decoy.ListenTCP("tcp", port, listen) }

// listen reads until the client is done. It never sends anything.
func listen(conn io.ReadWriter) { _, _ = io.Copy(io.Discard, conn) }
