// HELIOS-NET :: transport/goscan/goscan.go
// High-performance adaptive concurrent TCP port scanner & banner grabber in pure Go.
// Implements Bounded Worker Pool (Semaphore), non-blocking timeouts, and NDJSON streaming.

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// Version identifies the core build; the bridge reports it during health checks.
	Version = "HELIOS-NET Go Scanner 1.0.0 (pure stdlib)"

	// maxWorkers bounds concurrent dials so a wide range cannot exhaust file
	// descriptors or flood a target.
	maxWorkers = 300

	// scanTimeout bounds a single dial attempt.
	scanTimeout = 1200 * time.Millisecond

	// bannerTimeout bounds the greeting read on an already-open connection.
	bannerTimeout = 600 * time.Millisecond

	// bannerLimit caps how many bytes of a greeting are kept.
	bannerLimit = 256

	// commonPorts is the default sweep when the port argument is not parseable.
	commonPorts = "21,22,23,25,53,80,110,443,445,3306,3389,5432,8080"

	// maxRetries bounds extra dial attempts per port. A timeout is the only
	// failure worth retrying; a refusal is deterministic and retrying it only
	// adds load.
	maxRetries = 5

	// maxRatePerSecond bounds an optional per-scan dial pacing rate.
	maxRatePerSecond = 100000

	// maxScanTimeout bounds one dial attempt; a request above this is a mistake,
	// not a long scan.
	maxScanTimeout = 10 * time.Minute
)

// scanOptions carries per-request knobs. The zero value is the historical
// behaviour: one attempt per port, no pacing beyond the worker pool.
type scanOptions struct {
	timeout    time.Duration
	retries    int
	ratePerSec int
}

func defaultScanOptions() scanOptions {
	return scanOptions{timeout: scanTimeout}
}

// normalise validates a request's knobs instead of silently clamping them, so a
// caller that asks for something the core cannot honour learns about it.
func (o scanOptions) normalise() (scanOptions, error) {
	if o.timeout <= 0 {
		return o, errors.New("timeout must be positive")
	}
	if o.timeout > maxScanTimeout {
		return o, fmt.Errorf("timeout must not exceed %s", maxScanTimeout)
	}
	if o.retries < 0 || o.retries > maxRetries {
		return o, fmt.Errorf("retries must be between 0 and %d", maxRetries)
	}
	if o.ratePerSec < 0 || o.ratePerSec > maxRatePerSecond {
		return o, fmt.Errorf("rate must be between 0 and %d", maxRatePerSecond)
	}
	return o, nil
}

// rateLimiter spaces dial starts across a whole sweep. It serialises only the
// scheduling decision, never the dial or the banner read, and uses a monotonic
// "next slot" rather than sleeping a fixed interval per worker, so a slow dial
// cannot turn the configured rate into a lower one.
type rateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func newRateLimiter(perSecond int) *rateLimiter {
	if perSecond <= 0 {
		return nil
	}
	interval := time.Second / time.Duration(perSecond)
	if interval < time.Microsecond {
		interval = time.Microsecond
	}
	return &rateLimiter{interval: interval}
}

func (l *rateLimiter) wait() {
	if l == nil {
		return
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	slot := l.next
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if delay := time.Until(slot); delay > 0 {
		time.Sleep(delay)
	}
}

type TLSInfo struct {
	Version    string `json:"version"`
	ServerName string `json:"server_name,omitempty"`
	Issuer     string `json:"issuer,omitempty"`
	NotAfter   string `json:"not_after,omitempty"`
	Valid      bool   `json:"valid"`
}

type PortResult struct {
	Port      int      `json:"port"`
	Open      bool     `json:"open"`
	Banner    string   `json:"banner,omitempty"`
	Service   string   `json:"service,omitempty"`
	TLS       *TLSInfo `json:"tls,omitempty"`
	LatencyMs int64    `json:"latency_ms"`
	Time      string   `json:"time"`
	// Reason qualifies a closed port: "refused", "timeout", "unreachable" or
	// "error". A closed port is not one condition, and callers were previously
	// forced to guess from an empty result set.
	Reason string `json:"reason,omitempty"`
	// Attempts is set only when retries were used, so the historical record
	// shape is unchanged for a normal single-attempt scan.
	Attempts int `json:"attempts,omitempty"`
}

type ErrorEnvelope struct {
	Status    string `json:"status"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	Component string `json:"component"`
	Module    string `json:"module,omitempty"`
}

func emitEnvelope(code, message, module string) {
	env := ErrorEnvelope{
		Status:    "error",
		Code:      code,
		Message:   message,
		Component: "transport/goscan",
		Module:    module,
	}
	data, _ := json.Marshal(env)
	_, _ = fmt.Fprintln(os.Stderr, string(data))
}

// sanitizeBanner keeps printable ASCII, replaces everything else with a space,
// trims, and caps the length. Extracted so the escaping rules can be unit tested
// without opening a socket, and so a hostile peer can neither inject control
// bytes into the NDJSON stream nor inflate a result record.
func sanitizeBanner(raw string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r >= 32 && r < 127 {
			return r
		}
		return ' '
	}, raw)
	cleaned = strings.TrimSpace(cleaned)
	if len(cleaned) > bannerLimit {
		cleaned = cleaned[:bannerLimit]
	}
	return strings.TrimSpace(cleaned)
}

// grabBanner attempts to read a greeting banner from an open TCP connection with a strict timeout.
func grabBanner(conn net.Conn, port int) (string, string) {
	return grabBannerForHost(conn, port, "")
}

// httpHost is the value for the Host header. It uses the scanned target rather
// than a hard-coded localhost, because a virtual host answers differently for
// the name it was asked for. A non-default port is included, and JoinHostPort
// brackets IPv6 literals as the header syntax requires.
func httpHost(host string, port int) string {
	if port == 80 || port == 443 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// safeHostValue rejects targets that would let a crafted hostname inject a new
// header line into the HTTP probe. Dialling would usually fail later, but the
// request is built as a string, so this is checked before it is built.
func safeHostValue(host string) bool {
	return host != "" && !strings.ContainsAny(host, "\r\n\x00 \t/")
}

// safeTargetIP is the dial-boundary guard. The Python bridge resolves and
// authorizes names before invoking this worker; the Go process must never
// perform a second DNS lookup or accept a hostname from a standalone caller.
func safeTargetIP(host string) bool {
	return net.ParseIP(host) != nil
}

// tlsServerName is the SNI value. Browsers omit SNI for an IP literal and a
// certificate cannot match one, so an IP target yields "" instead of a fake
// name.
func tlsServerName(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return strings.TrimSuffix(host, ".")
}

// grabBannerForHost reads a passive greeting first and only then, on a known web
// port, sends one HTTP probe. The binary NUL in the search set is deliberate:
// control bytes in the target are as dangerous in a request line as CR/LF.
func grabBannerForHost(conn net.Conn, port int, host string) (string, string) {
	_ = conn.SetReadDeadline(time.Now().Add(bannerTimeout))
	reader := bufio.NewReader(conn)

	// Check if service sends data first (like SSH, FTP, SMTP)
	buf := make([]byte, bannerLimit)
	n, err := reader.Read(buf)
	if err == nil && n > 0 {
		cleaned := sanitizeBanner(string(buf[:n]))
		if cleaned != "" {
			return cleaned, guessServiceFromBanner(cleaned)
		}
	}

	// Active HTTP probing for web ports if no passive banner received
	if (port == 80 || port == 8080 || port == 8000 || port == 443 || port == 8443) &&
		safeHostValue(host) {
		request := "GET / HTTP/1.1\r\nHost: " + httpHost(host, port) +
			"\r\nUser-Agent: HELIOS-NET\r\nConnection: close\r\n\r\n"
		_ = conn.SetWriteDeadline(time.Now().Add(bannerTimeout))
		_, _ = conn.Write([]byte(request))
		_ = conn.SetReadDeadline(time.Now().Add(bannerTimeout))
		n, err = reader.Read(buf)
		if err == nil && n > 0 {
			cleaned := sanitizeBanner(string(buf[:n]))
			if cleaned != "" {
				return cleaned, "http"
			}
		}
	}

	return "", ""
}

// classifyDialError maps a dial failure onto the vocabulary the Python discovery
// layer already uses for a qualified state.
//
// The errno is compared numerically rather than through errors.Is(err,
// syscall.ECONNREFUSED): on Windows that constant and the value carried by a
// failed connectex differ, and the human-readable message is localised, so
// string matching is not an option either.
func classifyDialError(err error) string {
	if err == nil {
		return "open"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if isConnectionRefused(errno) {
			return "refused"
		}
		if isUnreachable(errno) {
			return "unreachable"
		}
	}
	return "error"
}

func isConnectionRefused(errno syscall.Errno) bool {
	if runtime.GOOS == "windows" {
		return errno == 10061 // WSAECONNREFUSED
	}
	return errno == syscall.ECONNREFUSED
}

func isUnreachable(errno syscall.Errno) bool {
	if runtime.GOOS == "windows" {
		return errno == 10051 || errno == 10065 // WSAENETUNREACH, WSAEHOSTUNREACH
	}
	return errno == syscall.ENETUNREACH || errno == syscall.EHOSTUNREACH
}

func guessServiceFromBanner(banner string) string {
	lower := strings.ToLower(banner)
	// Order matters: the more specific database name must be tested before the
	// generic "db" substring, otherwise MariaDB is misreported.
	if strings.Contains(lower, "ssh") {
		return "ssh"
	}
	if strings.Contains(lower, "http") || strings.Contains(lower, "html") {
		return "http"
	}
	if strings.Contains(lower, "ftp") {
		return "ftp"
	}
	if strings.Contains(lower, "smtp") || strings.Contains(lower, "mail") {
		return "smtp"
	}
	if strings.Contains(lower, "mariadb") {
		return "mariadb"
	}
	if strings.Contains(lower, "mysql") {
		return "mysql"
	}
	if strings.Contains(lower, "postgres") {
		return "postgresql"
	}
	if strings.Contains(lower, "redis") {
		return "redis"
	}
	if strings.Contains(lower, "telnet") {
		return "telnet"
	}
	return "unknown"
}

// knownServices is every name either detector can produce. resolveService
// validates against it so the function is total: it does not have to trust its
// caller to hand it a name rather than a raw banner.
var knownServices = map[string]bool{
	// guessServiceFromBanner
	"ssh": true, "http": true, "ftp": true, "smtp": true, "mariadb": true,
	"mysql": true, "postgresql": true, "redis": true, "telnet": true,
	// guessServiceFromPort
	"dns": true, "https": true, "smb": true, "mongodb": true, "tcp": true,
}

// resolveService decides what a discovered port is reported as.
//
// The banner wins whenever the peer identified itself with a name this core
// recognises. Otherwise the well-known port is the only evidence available, and
// returning "" is not a neutral choice: Service carries `omitempty`, so an empty
// string deletes the key from the NDJSON entirely and the Python bridge reports
// service "" for a port that was just proven open.
//
// The empty case is the common one, not an edge case. HTTP waits for a request
// and never greets, and plenty of services behind a firewall complete the
// handshake silently. The previous code only fell back on "unknown", which is
// what a *present but unrecognised* banner produces, so the fallback never ran
// for any port that said nothing at all.
//
// Anything that is not a known name is treated as no name. Passing a raw
// attacker-controlled banner straight through would put a hostile string in a
// field a consumer reads as a service name, and the only thing that made that
// safe was `json.Marshal` escaping it by luck rather than by decision.
func resolveService(bannerService string, port int) string {
	if knownServices[bannerService] {
		return bannerService
	}
	return guessServiceFromPort(port)
}

func guessServiceFromPort(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80, 8080, 8000:
		return "http"
	case 443, 8443:
		return "https"
	case 445:
		return "smb"
	case 3306:
		return "mysql"
	case 5432:
		return "postgresql"
	case 6379:
		return "redis"
	case 27017:
		return "mongodb"
	default:
		return "tcp"
	}
}

// defaultPorts is the sweep used when the argument carries no usable port.
func defaultPorts() []int {
	ports := make([]int, 0, 16)
	for _, p := range strings.Split(commonPorts, ",") {
		if val, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && validPort(val) {
			ports = append(ports, val)
		}
	}
	return ports
}

// validPort rejects values that cannot be dialled.
func validPort(p int) bool { return p >= 1 && p <= 65535 }

// dedupePorts removes repeats while preserving first-seen order. Without this,
// "80,80,443" and overlapping ranges such as "1-100,50-200" scan the same port
// twice, which double-counts the port in the result set and makes the reported
// count disagree with the number of distinct open ports.
func dedupePorts(ports []int) []int {
	if len(ports) < 2 {
		return ports
	}
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// parsePorts accepts "80", "1-1000", "80,443" or a fallback keyword.
//
// A well-formed but reversed range ("9-2") is a user error and yields an empty
// list so the caller reports PARSE_ERROR. Input that is not port-shaped at all
// falls back to the common sweep. The previous implementation tested for a bare
// "-" before checking the numbers, so any argument containing a hyphen
// ("not-a-port") silently scanned zero ports and reported success.
const maxWorkerPorts = 4096

func parsePortsStrict(arg string) ([]int, error) {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" || strings.EqualFold(trimmed, "common") || strings.EqualFold(trimmed, "default") {
		return defaultPorts(), nil
	}
	if strings.EqualFold(trimmed, "all") || strings.EqualFold(trimmed, "full") || trimmed == "1-65535" {
		return nil, fmt.Errorf("worker port limit is %d", maxWorkerPorts)
	}

	var ports []int
	for _, token := range strings.Split(trimmed, ",") {
		expanded, recognized := parsePortToken(strings.TrimSpace(token))
		if !recognized || len(expanded) == 0 {
			return nil, fmt.Errorf("invalid port token %q", token)
		}
		ports = append(ports, expanded...)
		if len(dedupePorts(ports)) > maxWorkerPorts {
			return nil, fmt.Errorf("worker port limit is %d", maxWorkerPorts)
		}
	}
	ports = dedupePorts(ports)
	if len(ports) == 0 {
		return nil, fmt.Errorf("port specification contains no valid ports")
	}
	return ports, nil
}

func parsePorts(arg string) []int {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		return defaultPorts()
	}

	// Named presets are handled explicitly. Previously any word fell through to
	// defaultPorts(), so `goscan host all` scanned 13 ports and reported success
	// instead of the 65535 the user asked for. A silently incomplete sweep is
	// worse than a slow one, because the report looks complete.
	switch strings.ToLower(trimmed) {
	case "common", "default":
		return defaultPorts()
	case "all", "full", "1-65535":
		all := make([]int, 0, 65535)
		for i := 1; i <= 65535; i++ {
			all = append(all, i)
		}
		return all
	}

	if strings.Contains(trimmed, ",") {
		var ports []int
		for _, p := range strings.Split(trimmed, ",") {
			expanded, _ := parsePortToken(p)
			ports = append(ports, expanded...)
		}
		if len(ports) > 0 {
			return dedupePorts(ports)
		}
		return defaultPorts()
	}

	if ports, recognized := parsePortToken(trimmed); recognized {
		return ports
	}

	return defaultPorts()
}

// parsePortToken expands one comma-separated element, which is either a single
// port ("443") or a range ("1-1024"). The bool reports whether the text was
// recognized as a port specification at all, which is what separates a typo from
// a deliberate request:
//
//   - ("1-100", true)   a range
//   - ("100-1", true)  recognized but reversed, so it yields no ports
//   - ("0", false)     a number that is out of port range
//   - ("nope", false)  not a port spec, so the caller may fall back
//
// The comma list previously accepted bare integers only, so "1-100,50-200"
// dropped both tokens, left the list empty, and fell through to defaultPorts().
// That returned 13 common ports for a request that reads as a 200-port sweep,
// and the caller saw a successful scan. Ranges are now parsed in both positions
// from this one function, so the two paths cannot drift apart again.
func parsePortToken(token string) ([]int, bool) {
	t := strings.TrimSpace(token)
	if t == "" {
		return nil, false
	}

	if val, err := strconv.Atoi(t); err == nil {
		if validPort(val) {
			return []int{val}, true
		}
		// A number outside 1-65535 is a bad value, not a deliberate
		// no-ports request, so the caller falls back to the default list.
		return nil, false
	}

	parts := strings.Split(t, "-")
	if len(parts) != 2 {
		return nil, false
	}
	start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil {
		return nil, false
	}
	// Both halves are numbers: treat this as a deliberate range request. A
	// reversed range is a typo rather than a request to wrap, and it resolves to
	// no ports instead of falling back to the default list.
	if start > end {
		return nil, true
	}

	// Clamp to the valid port range BEFORE allocating or looping.
	//
	// Sizing the slice from the raw request meant "1-999999999" asked for a
	// billion-element capacity, roughly 8 GB of virtual address space, and then
	// iterated a billion times to keep the 65535 ports that were actually valid.
	// On a 64-bit host the allocation is reserved rather than faulted in, so it
	// appeared to "work" while burning seconds of CPU per scan, and on a
	// memory-limited runner it would have failed outright. validPort() filtered
	// the values, but the allocation and the loop were already unbounded.
	lo, hi := start, end
	if lo < 1 {
		lo = 1
	}
	if hi > 65535 {
		hi = 65535
	}
	if lo > hi {
		// The whole range is outside the valid port space, e.g. "70000-80000".
		return nil, true
	}
	ports := make([]int, 0, hi-lo+1)
	for i := lo; i <= hi; i++ {
		ports = append(ports, i)
	}
	return ports, true
}

// parseScanArgs reads the two positional arguments and the optional tuning
// flags. Unknown options are rejected rather than ignored, because a typo in a
// rate flag that silently does nothing is worse than a parse error.
func parseScanArgs(args []string) (string, string, scanOptions, error) {
	opts := defaultScanOptions()
	if len(args) < 2 {
		return "", "", opts, errors.New("missing target or ports")
	}
	target, portArg := args[0], args[1]
	for i := 2; i < len(args); i++ {
		name := args[i]
		if i+1 >= len(args) {
			return "", "", opts, fmt.Errorf("%s needs a value", name)
		}
		value := args[i+1]
		i++
		switch name {
		case "--timeout-ms":
			ms, err := strconv.ParseInt(value, 10, 64)
			if err != nil || ms < 1 || ms > int64(maxScanTimeout/time.Millisecond) {
				return "", "", opts, fmt.Errorf("--timeout-ms must be between 1 and %d", maxScanTimeout/time.Millisecond)
			}
			opts.timeout = time.Duration(ms) * time.Millisecond
		case "--retries":
			n, err := strconv.Atoi(value)
			if err != nil {
				return "", "", opts, fmt.Errorf("invalid --retries %q", value)
			}
			opts.retries = n
		case "--rate":
			n, err := strconv.Atoi(value)
			if err != nil {
				return "", "", opts, fmt.Errorf("invalid --rate %q", value)
			}
			opts.ratePerSec = n
		default:
			return "", "", opts, fmt.Errorf("unknown option %q", name)
		}
	}
	normalised, err := opts.normalise()
	if err != nil {
		return "", "", opts, err
	}
	return target, portArg, normalised, nil
}

func main() {
	args := os.Args[1:]

	// Control subcommands: a core that cannot prove it works is a liability, and
	// the previous build shipped a binary that deadlocked on every real call
	// because nothing ever executed it. These run entirely offline.
	switch {
	case len(args) == 1 && args[0] == "selftest":
		os.Exit(runSelftest())
	case len(args) == 1 && args[0] == "serve":
		os.Exit(runServe())
	case len(args) == 1 && (args[0] == "version" || args[0] == "--version"):
		_, _ = fmt.Printf("%s\n", Version)
		os.Exit(0)
	case len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help"):
		usage()
		os.Exit(0)
	}

	emitEnvelope(
		"PARSE_ERROR",
		"standalone scanning is disabled; invoke the internal NDJSON worker through the scope-enforcing Python bridge",
		"goscan",
	)
	os.Exit(2)
}

// scanRequest is one line on the persistent worker's stdin.
type scanRequest struct {
	ID         int    `json:"id"`
	Target     string `json:"target"`
	Ports      string `json:"ports"`
	TimeoutMS  int64  `json:"timeout_ms,omitempty"`
	Retries    int    `json:"retries,omitempty"`
	RatePerSec int    `json:"rate_per_sec,omitempty"`
	ScopeCIDRs []string `json:"scope_cidrs"`
	ScopePorts []int    `json:"scope_ports,omitempty"`
}

// ScanSummary is the account of every port in a sweep, including the closed
// ones the results array omits. Without it a caller sees an empty results array
// and cannot tell "nothing was open" from "everything timed out".
func targetInScope(target string, cidrs []string) bool {
	ip := net.ParseIP(target)
	if ip == nil || len(cidrs) == 0 {
		return false
	}
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func portsWithinScope(ports, allowed []int) bool {
	if len(allowed) == 0 {
		return true
	}
	allow := make(map[int]struct{}, len(allowed))
	for _, port := range allowed {
		if !validPort(port) {
			return false
		}
		allow[port] = struct{}{}
	}
	for _, port := range ports {
		if _, ok := allow[port]; !ok {
			return false
		}
	}
	return true
}

type ScanSummary struct {
	Attempted   int `json:"attempted"`
	Open        int `json:"open"`
	Refused     int `json:"refused"`
	Timeout     int `json:"timeout"`
	Unreachable int `json:"unreachable"`
	Errors      int `json:"errors"`
}

// scanResponse is one line on the persistent worker's stdout. Keeping the port
// argument and the scan pool alive removes process startup from every sweep.
type scanResponse struct {
	ID      int          `json:"id"`
	Results []PortResult `json:"results"`
	Summary ScanSummary  `json:"summary"`
	Error   string       `json:"error,omitempty"`
}

// runServe reads one JSON request per line and writes one JSON response per
// line. It is the long-lived counterpart to the one-shot CLI: the Python bridge
// keeps this process alive so repeated sweeps do not pay process creation.
func runServe() int {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	encoder := json.NewEncoder(os.Stdout)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req scanRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = encoder.Encode(scanResponse{Error: "invalid request: " + err.Error()})
			continue
		}
		if req.Target == "" {
			_ = encoder.Encode(scanResponse{ID: req.ID, Error: "missing target"})
			continue
		}
		if !safeTargetIP(req.Target) {
			_ = encoder.Encode(scanResponse{ID: req.ID, Error: "target must be a pre-resolved IP literal authorized by the Python scope"})
			continue
		}
		ports, portErr := parsePortsStrict(req.Ports)
		if portErr != nil {
			_ = encoder.Encode(scanResponse{ID: req.ID, Error: portErr.Error()})
			continue
		}
		if !targetInScope(req.Target, req.ScopeCIDRs) {
			_ = encoder.Encode(scanResponse{ID: req.ID, Error: "target is outside the supplied authorization CIDRs"})
			continue
		}
		if !portsWithinScope(ports, req.ScopePorts) {
			_ = encoder.Encode(scanResponse{ID: req.ID, Error: "requested ports are outside the supplied authorization scope"})
			continue
		}
		opts := defaultScanOptions()
		if req.TimeoutMS != 0 {
			opts.timeout = time.Duration(req.TimeoutMS) * time.Millisecond
		}
		opts.retries = req.Retries
		opts.ratePerSec = req.RatePerSec
		opts, err := opts.normalise()
		if err != nil {
			_ = encoder.Encode(scanResponse{ID: req.ID, Error: err.Error()})
			continue
		}

		resultsChan, wait := startScanWithOptions(req.Target, ports, opts)
		results := make([]PortResult, 0)
		summary := ScanSummary{Attempted: len(ports)}
		for res := range resultsChan {
			if res.Open {
				summary.Open++
				results = append(results, res)
				continue
			}
			switch res.Reason {
			case "refused":
				summary.Refused++
			case "timeout":
				summary.Timeout++
			case "unreachable":
				summary.Unreachable++
			default:
				summary.Errors++
			}
		}
		wait()
		if err := encoder.Encode(scanResponse{ID: req.ID, Results: results, Summary: summary}); err != nil {
			emitEnvelope("IO_ERROR", "failed writing serve response: "+err.Error(), "goscan")
			return 3
		}
	}
	if err := scanner.Err(); err != nil {
		emitEnvelope("IO_ERROR", "serve stdin closed with error: "+err.Error(), "goscan")
		return 3
	}
	return 0
}

func usage() {
	_, _ = fmt.Fprintln(os.Stderr, "usage:")
	_, _ = fmt.Fprintln(os.Stderr, "  goscan serve                  internal NDJSON worker (Python scope bridge only)")
	_, _ = fmt.Fprintln(os.Stderr, "  goscan selftest               run offline internal checks")
	_, _ = fmt.Fprintln(os.Stderr, "  goscan version                print the version string")
}

// scanPortWithOptions dials one port and reports it. It runs on a pool worker
// rather than on its own goroutine, so it takes no semaphore and no WaitGroup:
// the number of workers already bounds how many of these run at once. A per-port
// semaphore here would be a second, weaker bound that buys nothing.
func scanPortWithOptions(
	host string,
	port int,
	opts scanOptions,
	limiter *rateLimiter,
	results chan<- PortResult,
) {
	if !safeTargetIP(host) || !validPort(port) {
		results <- PortResult{
			Port:   port,
			Open:   false,
			Reason: "invalid-target",
			Time:   time.Now().Format(time.RFC3339),
		}
		return
	}
	// JoinHostPort brackets IPv6 literals, so IPv6 targets are dialable
	// instead of being mis-parsed as host:port.
	target := net.JoinHostPort(host, strconv.Itoa(port))

	var conn net.Conn
	var reason string
	var latency int64
	attempts := 0
	for attempts < opts.retries+1 {
		limiter.wait()
		start := time.Now()
		opened, err := net.DialTimeout("tcp", target, opts.timeout)
		latency = time.Since(start).Milliseconds()
		attempts++
		if err == nil {
			conn = opened
			reason = "open"
			break
		}
		reason = classifyDialError(err)
		if reason != "timeout" {
			break
		}
	}

	if conn == nil {
		results <- PortResult{
			Port:      port,
			Open:      false,
			LatencyMs: latency,
			Time:      time.Now().Format(time.RFC3339),
			Reason:    reason,
			Attempts:  attemptsIfRetried(attempts),
		}
		return
	}
	defer func() { _ = conn.Close() }()

	var tlsInfo *TLSInfo
	bannerConn := conn
	if port == 443 || port == 8443 {
		serverName := tlsServerName(host)
		tlsConn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         serverName,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(opts.timeout))
		if handshakeErr := tlsConn.Handshake(); handshakeErr == nil {
			state := tlsConn.ConnectionState()
			versionStr := "TLS 1.2"
			if state.Version == tls.VersionTLS13 {
				versionStr = "TLS 1.3"
			}
			tlsInfo = &TLSInfo{
				Version:    versionStr,
				ServerName: serverName,
				Valid:      true,
			}
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				tlsInfo.Issuer = cert.Issuer.CommonName
				tlsInfo.NotAfter = cert.NotAfter.Format(time.RFC3339)
				tlsInfo.Valid = time.Now().Before(cert.NotAfter)
			}
			// Read and probe over the TLS session. Using the raw conn here
			// would mix plaintext HTTP into an encrypted session.
			bannerConn = tlsConn
		}
	}
	banner, service := grabBannerForHost(bannerConn, port, host)
	results <- PortResult{
		Port:      port,
		Open:      true,
		Banner:    banner,
		Service:   resolveService(service, port),
		TLS:       tlsInfo,
		LatencyMs: latency,
		Time:      time.Now().Format(time.RFC3339),
		Attempts:  attemptsIfRetried(attempts),
	}
}

func attemptsIfRetried(attempts int) int {
	if attempts > 1 {
		return attempts
	}
	return 0
}

// startScan dispatches the sweep over a fixed set of workers and returns the
// result stream plus a wait function. Extracted from main so tests can drive the
// real scan path.
//
// The pool size is the concurrency bound. An earlier version spawned one
// goroutine per port and had them contend for a counting semaphore, which capped
// concurrent *dials* but not goroutines: a full sweep measured 55252 live
// goroutines against maxWorkers=300, so tens of megabytes of stacks went into
// running three hundred connections. Workers pulling from a shared channel bound
// both numbers by the same constant, and pool_bounds_test.go holds that bound.
//
// resultsChan is buffered to the size of the sweep, so a worker can never block
// on a result send even if the consumer stops reading, and no drain goroutine
// is needed for it.
func startScan(targetIP string, ports []int, timeout time.Duration) (chan PortResult, func()) {
	opts := defaultScanOptions()
	opts.timeout = timeout
	return startScanWithOptions(targetIP, ports, opts)
}

func startScanWithOptions(
	targetIP string,
	ports []int,
	opts scanOptions,
) (chan PortResult, func()) {
	// Nothing to scan: close the stream up front, otherwise a consumer ranging
	// over it waits for a closer that zero workers would never run.
	if len(ports) == 0 {
		resultsChan := make(chan PortResult)
		close(resultsChan)
		return resultsChan, func() {}
	}

	// Pre-filled and closed, so workers only ever range over it. Buffering the
	// whole sweep keeps the port hand-off non-blocking without a feeder
	// goroutine, which is the allocation the fix is meant to remove.
	work := make(chan int, len(ports))
	for _, p := range ports {
		work <- p
	}
	close(work)

	workers := maxWorkersFor(len(ports))
	resultsChan := make(chan PortResult, len(ports))
	limiter := newRateLimiter(opts.ratePerSec)

	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for port := range work {
				scanPortWithOptions(targetIP, port, opts, limiter, resultsChan)
			}
		}()
	}

	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	return resultsChan, wg.Wait
}

// maxWorkersFor caps concurrency at the pool size without ever under-filling the
// semaphore, which is what previously caused the deadlock.
func maxWorkersFor(ports int) int {
	if ports < maxWorkers {
		return ports
	}
	return maxWorkers
}
