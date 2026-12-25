package sshdecoy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"sync"

	"golang.org/x/crypto/ssh"
)

// hostKeys returns the keys that identify this machine to SSH clients. They're made when first needed and
// kept in memory, because the agent has no disk to write to. Every ssh decoy of the agent shares them, as on
// a real machine.
var hostKeys = sync.OnceValues(func() ([]ssh.Signer, error) { return makeHostKeys(generators) })

// generators make the same kinds of key as OpenSSH does, so that old clients can connect too.
var generators = []func() (crypto.Signer, error){
	func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 3072) },
	func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) },
	func() (crypto.Signer, error) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	},
}

func makeHostKeys(generators []func() (crypto.Signer, error)) ([]ssh.Signer, error) {
	var signers []ssh.Signer
	for _, generate := range generators {
		key, err := generate()
		if err != nil {
			return nil, fmt.Errorf("can't make an SSH host key: %w", err)
		}
		signer, err := ssh.NewSignerFromSigner(key)
		if err != nil {
			return nil, fmt.Errorf("can't use an SSH host key: %w", err)
		}
		signers = append(signers, signer)
	}
	return signers, nil
}
