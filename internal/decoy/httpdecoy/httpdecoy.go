package httpdecoy

import (
	"bufio"
	"io"
	"strconv"
	"strings"

	"github.com/busybody-dev/agent/internal/decoy"
)

// reply asks for a username and password with HTTP Basic authentication. Every request gets it, whatever it
// asked for and whether or not it holds a login, so every login looks wrong. The connection closes after it,
// so each request is its own connection and its own hit.
const reply = "HTTP/1.1 401 Unauthorized\r\n" +
	"WWW-Authenticate: Basic realm=\"Restricted\"\r\n" +
	"Content-Length: 0\r\n" +
	"Connection: close\r\n" +
	"\r\n"

// Listen opens the port on every address of the machine.
func Listen(port uint16) (*decoy.TCP, error) { return decoy.ListenTCP("http", port, talk) }

func talk(conn io.ReadWriter) {
	// If the request ends early, reply anyway. The client may still be there.
	_ = readRequest(bufio.NewReader(conn))
	_, _ = io.WriteString(conn, reply)
}

// readRequest reads up to the end of a request. It only looks for where the request ends and accepts nearly
// anything as one, because a broken request can be an attack, and that's worth recording in full. The size of
// a request is limited by the reader.
func readRequest(r *bufio.Reader) error {
	first, err := readLine(r)
	if first == "" && err == nil {
		// Some clients send an empty line before the request.
		first, err = readLine(r)
	}
	var length int64
	var chunked bool
	for line := first; line != ""; line, err = readLine(r) {
		name, value, _ := strings.Cut(line, ":")
		// A line that starts with a space continues the header above it, so that space has to stay.
		switch strings.ToLower(strings.TrimRight(name, " \t")) {
		case "content-length":
			length = parseSize(value, 10)
		case "transfer-encoding":
			chunked = strings.Contains(strings.ToLower(value), "chunked")
		}
	}
	if err != nil {
		return err
	}
	if chunked {
		return skipChunks(r)
	}
	_, err = io.CopyN(io.Discard, r, length)
	return err
}

// skipChunks reads a body sent in chunks, each with its size on the line before it.
func skipChunks(r *bufio.Reader) error {
	for {
		line, err := readLine(r)
		if err != nil {
			return err
		}
		size, _, _ := strings.Cut(line, ";")
		n := parseSize(size, 16)
		if n == 0 {
			break
		}
		if _, err := io.CopyN(io.Discard, r, n); err != nil {
			return err
		}
		if _, err := readLine(r); err != nil {
			return err
		}
	}
	// More headers can follow the last chunk.
	for {
		if line, err := readLine(r); line == "" || err != nil {
			return err
		}
	}
}

// readLine returns the next line without its line ending. On an error it returns no line.
func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// parseSize returns 0 for anything that isn't a size, which means there's nothing more to wait for. A size
// that's too big for an int64 becomes the biggest one.
func parseSize(s string, base int) int64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), base, 63)
	return int64(n)
}
