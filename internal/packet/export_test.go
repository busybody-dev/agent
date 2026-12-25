package packet

// OpenLoopback is Open, but it also detects packets from the machine to itself.
func OpenLoopback(kinds ...Kind) (*Mode, error) { return open(0, listen, kinds) }

// OpenIgnoringAnother is Open, but it ignores another interface than loopback. So to this, packets over loopback look
// like packets from another machine do to Open.
func OpenIgnoringAnother(kinds ...Kind) (*Mode, error) { return open(loopback+1, listen, kinds) }
