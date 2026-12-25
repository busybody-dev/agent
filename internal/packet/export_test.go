package packet

// OpenLoopback is Open, but it also detects packets from the machine to itself.
func OpenLoopback(kinds ...Kind) (*Mode, error) { return open(true, listen, kinds) }
