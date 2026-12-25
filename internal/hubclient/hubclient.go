package hubclient

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/protocol"
)

// These are all part of the protocol. See docs/protocol.md.
const (
	path           = "/v1/events"
	maxBody        = 1 << 20
	requestTimeout = 10 * time.Second
	heartbeatEvery = 60 * time.Second
	// The wait after a temporary problem starts at firstRetry and doubles up to maxRetry.
	firstRetry = time.Second
	maxRetry   = 60 * time.Second
	// rejectedRetry is the wait after the hub rejects the token.
	rejectedRetry = 60 * time.Second
	// maxRetryAfter is the longest wait a hub can ask for.
	maxRetryAfter = 5 * time.Minute
	// flushTime is how long the agent keeps trying to send the last hits when it stops.
	flushTime = 5 * time.Second
)

// idleTime is how long the client waits for a hit before it says that it still works.
const idleTime = time.Minute

// The parts of the client that can get stuck.
const (
	hitsPart       = "sending hits"
	heartbeatsPart = "sending heartbeats"
)

// Client sends hits and heartbeats to the hub.
type Client struct {
	token   config.Secret
	name    string
	address string
	version string
	log     *slog.Logger
	// request is copied for every request. The token is only added to the copy.
	request *http.Request
	// proxy is where the agent connects instead of the hub. It's nil when there is no proxy.
	proxy *url.URL
	queue *queue

	// Hits and heartbeats are sent separately, so each has its own state.
	hits       state
	heartbeats state
	// They also don't share connections. When the agent stops, it gives up on a heartbeat, and Go can then close the
	// connection just after a request for hits started to use it. The hub could get those hits twice.
	hitsHTTP       *http.Client
	heartbeatsHTTP *http.Client
	// failures counts the temporary problems since hits last got through.
	failures int
	// lastAddress is this machine's own address in the last heartbeat that had one.
	lastAddress string
	// batchSize is the most hits to send at once. After a temporary problem it's 1, because a full batch may be more
	// than a slow connection can send in time, or may have a hit that the hub can't handle. It then grows again.
	batchSize int
	// asideFailures counts the failures since a hit that was set aside last got through, and asideAt is when to try
	// the next one. They have waits of their own, so that other hits don't have to wait for them.
	asideFailures int
	asideAt       time.Time
	delivery      delivery
	// promise says that a part works, and will say so again within a certain time.
	promise func(part string, within time.Duration)
}

// New returns a client for the hub in cfg. It connects through a proxy if the standard variables HTTPS_PROXY
// and NO_PROXY say so. Nothing is sent until Run.
func New(cfg config.Config, version string, log *slog.Logger) (*Client, error) {
	return newClient(cfg, version, log, http.ProxyFromEnvironment)
}

func newClient(cfg config.Config, version string, log *slog.Logger,
	findProxy func(*http.Request) (*url.URL, error)) (*Client, error) {
	request, err := http.NewRequest(http.MethodPost, cfg.Hub+path, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "busybody-agent/"+version)
	proxy, err := findProxy(request)
	if err != nil {
		// The error can have the proxy's password in it.
		return nil, errors.New("the proxy settings can't be used. Check HTTPS_PROXY and NO_PROXY")
	}
	if proxy != nil {
		log.Info("The agent connects to the hub through a proxy.", "proxy", proxy.Host)
	}
	return &Client{
		token:     cfg.Token,
		name:      cfg.Name,
		address:   cfg.Address,
		version:   version,
		log:       log,
		request:   request,
		proxy:     proxy,
		queue:     newQueue(),
		batchSize: math.MaxInt,

		hits:           state{log: log.With("sending", "hits")},
		heartbeats:     state{log: log.With("sending", "heartbeats")},
		hitsHTTP:       newHTTP(proxy),
		heartbeatsHTTP: newHTTP(proxy),
	}, nil
}

// newHTTP returns an HTTP client with connections of its own.
func newHTTP(proxy *url.URL) *http.Client {
	return &http.Client{
		Timeout: requestTimeout,
		// A redirect could send the token to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:                  http.ProxyURL(proxy),
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			DisableCompression:     true,
		},
	}
}

// Report queues a hit to be sent. It never waits for the hub, and is safe to use from several goroutines at
// once.
func (c *Client) Report(hit protocol.Hit) {
	hit.Agent = c.name
	data, err := json.Marshal(hit)
	if err != nil {
		c.queue.drop(1)
		c.log.Error("A hit was lost, because it can't be written as JSON. Please report this bug.", "hit", hit.ID)
		return
	}
	c.warnIfFull(c.queue.add(item{id: hit.ID, data: data}))
}

func (c *Client) warnIfFull(full bool) {
	if full {
		c.log.Error("Too many hits are waiting for the hub, so the oldest are being dropped. " +
			"The next heartbeat that gets through says how many.")
	}
}

// Run sends hits as they're reported, and a heartbeat now and every minute. heartbeat supplies what the client
// doesn't know. Each part of the client that works calls promise, and calls it again within the given time. A
// part that doesn't is stuck.
//
// When ctx is done, Run tries for a few seconds to send the hits that are left, and returns. Stop the decoys
// first, so that their last hits are included.
func (c *Client) Run(ctx context.Context, heartbeat func() protocol.Heartbeat,
	promise func(part string, within time.Duration)) {
	c.promise = promise
	var running sync.WaitGroup
	defer running.Wait()
	running.Go(func() { c.sendHeartbeats(ctx, heartbeat) })

	// Requests for hits outlive ctx for a while. The hub may already have the hits of a request that's on its
	// way, so cutting it off and sending them again would make duplicates.
	requests, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	context.AfterFunc(ctx, func() { time.AfterFunc(flushTime, cancel) })
	c.sendHits(ctx, requests)
	c.flush(requests)
}

// sendHits sends hits until ctx is done. Requests that have started then go on until requests is done.
func (c *Client) sendHits(ctx, requests context.Context) {
	for {
		batch := c.queue.take(c.batchSize)
		rest, wait := c.deliver(requests, batch)
		c.warnIfFull(c.queue.putBack(rest))
		if wait == 0 {
			wait = c.retryAside(requests)
		}
		var wake chan struct{}
		if wait == 0 && len(batch) == 0 { // There is nothing to do until a new hit, or until it's time to try an old one.
			wait, wake = idleTime, c.queue.wake
			if c.queue.hasAside() {
				wait = min(max(time.Until(c.asideAt), 0), idleTime)
			}
		}
		c.promise(hitsPart, wait)
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-time.After(wait):
		}
	}
}

// retryAside tries one of the hits that were set aside, if it's time. It returns how long to wait before sending
// anything else, which is 0 if only this hit is the problem.
func (c *Client) retryAside(ctx context.Context) time.Duration {
	if time.Now().Before(c.asideAt) {
		return 0
	}
	hit := c.queue.takeAside()
	if len(hit) == 0 {
		return 0
	}
	c.promise(hitsPart, requestTimeout)
	answer := c.post(ctx, c.hitsHTTP, body(hit))
	if answer.broken() {
		c.delivery.failed(answer)
		if c.hits.problem == "" && !hit[0].blamed {
			hit[0].blamed = true
			c.log.Error("The hub can't handle a hit, although it accepts others. The agent keeps trying, and sends the "+
				"others first.", "hit", hit[0].id, "status", answer.status)
		}
		c.warnIfFull(c.queue.setAside(hit))
		c.asideAt = time.Now().Add(backoff(&c.asideFailures))
		return 0
	}
	c.asideFailures = 0
	rest, wait := c.handle(ctx, hit, answer)
	c.warnIfFull(c.queue.setAside(rest))
	return wait
}

// flush tries to send what's left, until flushTime is over. It gives up earlier if the hub wants it to wait longer than
// that.
func (c *Client) flush(ctx context.Context) {
	end := time.Now().Add(flushTime)
	for ctx.Err() == nil {
		batch := c.queue.take(c.batchSize)
		if len(batch) == 0 {
			batch = c.queue.takeAside()
		}
		if len(batch) == 0 {
			return
		}
		c.failures = 0 // There's no time for long waits.
		rest, wait := c.deliver(ctx, batch)
		c.queue.putBack(rest)
		if wait >= time.Until(end) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	if waiting, _ := c.queue.counts(); waiting > 0 {
		c.log.Error("The agent stopped before every hit was sent. The rest are lost.", "hits", waiting)
	}
}

// deliver sends hits, if there are any. It returns the ones that still have to be sent, and how long to wait before
// that.
func (c *Client) deliver(ctx context.Context, batch []item) (rest []item, wait time.Duration) {
	if len(batch) == 0 {
		return nil, 0
	}
	c.promise(hitsPart, requestTimeout)
	return c.handle(ctx, batch, c.post(ctx, c.hitsHTTP, body(batch)))
}

// handle does what the hub's answer to a batch asks for. It returns the same as deliver.
func (c *Client) handle(ctx context.Context, batch []item, answer answer) (rest []item, wait time.Duration) {
	switch answer.kind {
	case accepted:
		c.hits.ok()
		c.delivery.ok()
		c.failures = 0
		c.batchSize = max(c.batchSize, 2*len(batch))
		return nil, 0
	case refused:
		if len(batch) == 1 {
			c.queue.drop(1)
			c.delivery.ok() // It didn't get through, but it doesn't hold up anything either.
			c.log.Error("The hub refused a hit, so it was dropped.", "hit", batch[0].id, "status", answer.status)
			return nil, 0
		}
		// The hub accepts or refuses a batch as a whole. Split it until only what it refuses is left.
		half := len(batch) / 2
		rest, wait = c.deliver(ctx, batch[:half])
		if wait > 0 {
			return append(rest, batch[half:]...), wait
		}
		return c.deliver(ctx, batch[half:])
	case rejected:
		wait = rejectedRetry
	case slowDown:
		wait = answer.retryAfter
	default:
		wait = backoff(&c.failures)
		c.batchSize = 1
	}
	if ctx.Err() == nil {
		c.hits.failed(answer)
		c.delivery.failed(answer)
	}
	if answer.broken() && len(batch) == 1 {
		// Either the hub has a problem, or this hit is the problem. Nothing tells which, so keep the hit, but let the
		// others go first.
		c.warnIfFull(c.queue.setAside(batch))
		c.asideFailures = max(c.asideFailures, 1) // This was the first.
		return nil, wait
	}
	return batch, wait
}

// backoff counts a temporary problem, and returns the wait after it. The random part keeps many agents from coming
// back at the same moment after an outage.
func backoff(failures *int) time.Duration {
	wait := min(firstRetry<<min(*failures, 10), maxRetry)
	*failures++
	return min(time.Duration(float64(wait)*(0.8+0.4*rand.Float64())), maxRetry)
}

// body joins hits into the body of a request: a single event, or a list of them.
func body(batch []item) []byte {
	if len(batch) == 1 {
		return batch[0].data
	}
	data := make([][]byte, len(batch))
	for i := range batch {
		data[i] = batch[i].data
	}
	return append(append([]byte("["), bytes.Join(data, []byte(","))...), ']')
}

func (c *Client) sendHeartbeats(ctx context.Context, heartbeat func() protocol.Heartbeat) {
	ticker := time.NewTicker(heartbeatEvery)
	defer ticker.Stop()
	for {
		c.promise(heartbeatsPart, heartbeatEvery)
		c.sendHeartbeat(ctx, heartbeat())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// sendHeartbeat sends one heartbeat. If that fails, the next one replaces it.
func (c *Client) sendHeartbeat(ctx context.Context, h protocol.Heartbeat) {
	h.Agent = c.name
	h.Version = c.version
	h.Address = c.address
	if h.Address == "" {
		// Looking it up can fail when an attack on the decoys has used up all file handles.
		c.lastAddress = cmp.Or(c.localAddress(ctx), c.lastAddress)
		h.Address = c.lastAddress
	}
	_, dropped := c.queue.counts()
	h.DroppedHits += dropped
	h.Warnings = append(h.Warnings, c.delivery.warnings()...)

	data, err := json.Marshal(h)
	if err != nil {
		c.log.Error("A heartbeat can't be written as JSON. Please report this bug.")
		return
	}
	answer := c.post(ctx, c.heartbeatsHTTP, data)
	switch {
	case answer.kind == accepted:
		c.heartbeats.ok()
	case ctx.Err() == nil:
		c.heartbeats.failed(answer)
	}
}

// localAddress returns the address this machine uses to reach the hub or its proxy, or nothing if it can't
// tell. Connecting a UDP socket only picks a route. It sends nothing, so the port doesn't matter.
func (c *Client) localAddress(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	to := c.request.URL
	if c.proxy != nil {
		to = c.proxy
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(to.Hostname(), "443"))
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone("").String()
}

// post makes one request. It never reads the body of the answer.
func (c *Client) post(ctx context.Context, client *http.Client, data []byte) answer {
	request := c.request.Clone(ctx)
	request.Header.Set("Authorization", "Bearer "+c.token.Reveal())
	request.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	request.Body, _ = request.GetBody()
	request.ContentLength = int64(len(data))
	// A hub can close a connection just as the agent uses it again. This tells Go that it's safe to send the request
	// again on a new one, because every event has an ID. A header without a value isn't sent.
	request.Header["Idempotency-Key"] = nil
	response, err := client.Do(request)
	if err != nil {
		return answer{kind: temporary, err: err}
	}
	_ = response.Body.Close()
	return classify(response.StatusCode, response.Header.Get("Retry-After"), time.Now())
}

// classify decides what an answer means.
func classify(status int, retryAfter string, now time.Time) answer {
	a := answer{status: status, kind: temporary}
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge:
		a.kind = refused
	case http.StatusUnauthorized, http.StatusForbidden:
		a.kind = rejected
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		if wait, ok := parseRetryAfter(retryAfter, now); ok {
			a.kind, a.retryAfter = slowDown, wait
		}
	default:
		if status >= 200 && status <= 299 {
			a.kind = accepted
		}
	}
	return a
}

// parseRetryAfter reads a Retry-After header, which holds a number of seconds or a date. The result is at
// least firstRetry, so that a hub can't make the agent send without a pause.
func parseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	var wait time.Duration
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		wait = time.Duration(seconds) * time.Second
	} else if date, err := http.ParseTime(value); err == nil {
		wait = date.Sub(now)
	} else {
		return 0, false
	}
	return min(max(wait, firstRetry), maxRetryAfter), true
}
