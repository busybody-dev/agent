//go:build e2e

package e2e

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The test starts its own binary in other containers, to do these jobs there.
func TestMain(m *testing.M) {
	jobs := map[string]func(string) error{"": nil, "attack": attack, "scan": scan, "ssh": attackSSH, "ports": ports, "hold": hold}
	job, known := jobs[os.Getenv("JOB")]
	switch {
	case !known:
		fmt.Println("there is no such job")
		os.Exit(1)
	case job == nil:
		os.Exit(m.Run())
	}
	if err := job(os.Getenv("TARGET")); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

const (
	scanFrom = 40000 // The source port of the scans.
	noDecoy  = 3389
	onlyUDP  = 161 // This port has a udp decoy, but nothing on TCP.
	window   = 1024
)

// attack touches every type of decoy at the target, and scans it.
func attack(target string) error {
	return errors.Join(attackTCP(target), attackUDP(target), attackHTTP(target), attackSSH(target), scan(target), echo(target))
}

func attackTCP(target string) error {
	conn, err := net.Dial("tcp", target+":5432")
	if err != nil {
		return err
	}
	_, err = conn.Write([]byte("hello \x00\xff"))
	return errors.Join(err, conn.Close())
}

func attackUDP(target string) error {
	conn, err := net.Dial("udp", target+":161")
	if err != nil {
		return err
	}
	_, err = conn.Write([]byte("public"))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, readErr := conn.Read(make([]byte, 100)); !errors.Is(readErr, os.ErrDeadlineExceeded) {
		err = errors.Join(err, fmt.Errorf("the udp decoy answered %d bytes, %v", n, readErr))
	}
	return errors.Join(err, conn.Close())
}

func attackHTTP(target string) error {
	request, err := http.NewRequest(http.MethodGet, "http://"+target+":8080/admin", nil)
	if err != nil {
		return err
	}
	request.SetBasicAuth("admin", "hunter2")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("the http decoy answered %s", response.Status)
	}
	return nil
}

func attackSSH(target string) error {
	_, err := ssh.Dial("tcp", target+":22", &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("toor")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		return fmt.Errorf("the ssh decoy didn't refuse the login: %v", err)
	}
	return nil
}

// The TCP flags that each kind of scan sends.
const (
	synScan  = 0x02 // nmap -sS
	finScan  = 0x01 // nmap -sF
	nullScan = 0    // nmap -sN
	xmasScan = 0x29 // nmap -sX
)

// scan does what nmap does: it sends a SYN and never finishes the connection, or sends packets that no connection has.
func scan(target string) error {
	conn, err := net.Dial("ip4:6", target)
	if err != nil {
		return err
	}
	for _, flags := range []byte{synScan, finScan, nullScan, xmasScan} {
		for _, port := range []uint16{noDecoy, onlyUDP, 5432} {
			if _, err := conn.Write(segment(conn.LocalAddr().String(), target, port, flags)); err != nil {
				return err
			}
		}
	}
	return conn.Close()
}

// segment returns a TCP packet without data, with its checksum.
func segment(from, to string, port uint16, flags byte) []byte {
	header := make([]byte, 20)
	binary.BigEndian.PutUint16(header, scanFrom)
	binary.BigEndian.PutUint16(header[2:], port)
	header[12], header[13] = 5<<4, flags
	binary.BigEndian.PutUint16(header[14:], window)
	// The checksum also covers the addresses, the protocol and the length.
	sum := append(netip.MustParseAddr(from).AsSlice(), netip.MustParseAddr(to).AsSlice()...)
	binary.BigEndian.PutUint16(header[16:], checksum(append(append(sum, 0, 6, 0, 20), header...)))
	return header
}

func checksum(data []byte) uint16 {
	sum := uint32(0)
	for i := 0; i < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// echo sends three ICMP echo requests, and expects an answer from the operating system.
func echo(target string) error {
	conn, err := net.Dial("ip4:1", target)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	for range 3 {
		if _, err := conn.Write([]byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}); err != nil {
			return err
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 100))
	return err
}

// ports prints every port that is open in this container's network, such as "tcp 22".
func ports(string) error {
	for file, open := range map[string]string{"tcp": "0A", "tcp6": "0A", "udp": "07", "udp6": "07"} {
		data, err := os.ReadFile("/proc/net/" + file)
		if errors.Is(err, os.ErrNotExist) {
			continue // No IPv6.
		}
		if err != nil {
			return err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n")[1:] {
			fields := strings.Fields(line) // The number, local address, remote address, then the state.
			ip, port, _ := strings.Cut(fields[1], ":")
			number, err := strconv.ParseUint(port, 16, 16)
			if err != nil {
				return err
			}
			// 127.0.0.11 is Docker's own DNS server.
			if fields[3] == open && ip != "0B00007F" {
				fmt.Println(strings.TrimSuffix(file, "6"), number)
			}
		}
	}
	return nil
}

// hold takes a port, so that a decoy in the same network can't have it.
func hold(string) error {
	l, err := net.Listen("tcp", ":5432")
	if err != nil {
		return err
	}
	fmt.Println("holding")
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, conn)
	}
}
