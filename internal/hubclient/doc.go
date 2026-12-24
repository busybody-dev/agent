// Package hubclient sends hits and heartbeats to the configured hub. It queues hits in bounded memory and
// retries, so a slow or unreachable hub never blocks a decoy. The hub itself is a separate product.
package hubclient
