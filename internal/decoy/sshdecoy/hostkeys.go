package sshdecoy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

// hostKeys returns the keys that identify this machine to SSH clients. They're made when first needed and
// kept in memory, because the agent has no disk to write to. Every ssh decoy of the agent shares them, as on
// a real machine.
var hostKeys = sync.OnceValues(func() ([]ssh.Signer, error) { return makeHostKeys(generators) })

// generators make the same kinds of key as OpenSSH does, in the same order.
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
		if s, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
			signers = append(signers, rsaSigner{s, ssh.KeyAlgoRSASHA512}, rsaSigner{s, ssh.KeyAlgoRSASHA256})
			continue
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

// rsaSigner signs with an RSA key in one way only. By itself, the library offers the ways in another order than OpenSSH
// does, and SHA-1 too, which OpenSSH doesn't. It offers a key under the name of its type, so the type is the way to sign.
type rsaSigner struct {
	ssh.AlgorithmSigner
	algorithm string
}

func (s rsaSigner) PublicKey() ssh.PublicKey {
	return rsaKey{s.AlgorithmSigner.PublicKey(), s.algorithm}
}

func (s rsaSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(random, data, s.algorithm)
}

type rsaKey struct {
	ssh.PublicKey
	algorithm string
}

func (k rsaKey) Type() string { return k.algorithm }
