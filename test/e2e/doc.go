// Package e2e tests the built image from the outside, with Docker: it runs the agent as a user would, attacks
// it from another container, and checks what arrives at a fake hub.
//
// It needs the e2e build tag, and the image to test:
//
//	docker build --build-arg VERSION=2026.1225.1 -t agent .
//	CGO_ENABLED=0 IMAGE=agent VERSION=2026.1225.1 go test -tags e2e ./test/e2e
//
// The tests that start with TestDocs run the examples in the docs. They also need Docker Compose, kind, kubectl, Helm,
// nmap, ssh and sudo. TestDocsFlatcar needs QEMU, and FLATCAR set to the path of Flatcar's QEMU image. TestDocsReleased
// needs cosign, and a release to test. Leave them out with -skip '^TestDocs'.
package e2e
