// Package packet is packet mode: it reads raw packets when NET_RAW is available. Each kind of packet it
// detects has its own package below this one and doesn't depend on the others.
//
// It only ever reads. The operating system answers the packets, or doesn't.
package packet
