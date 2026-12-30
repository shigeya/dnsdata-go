package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shigeya/dnsdata-go/dnssec"
	"github.com/shigeya/dnsdata-go/internal/dnsname"
	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/resolver/auth"
	"github.com/shigeya/dnsdata-go/resolver/doh"
	"github.com/shigeya/dnsdata-go/resolver/dot"
	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
)

const defaultTimeout = 10 * time.Second

const (
	exitOK         = 0
	exitQueryError = 1
	exitUsage      = 2
)

// env carries what run needs from the outside, so tests can swap the
// transport and the clock.
type env struct {
	stdout, stderr io.Writer
	now            func() time.Time
	newResolver    func(cfg config) verifier.Resolver
}

type config struct {
	transport transport
	// server is normalised for the transport: ip:port (udp), host:port
	// (dot) or the URL as given (doh).
	server  string
	anchors *dnssec.RootAnchors
	cd      bool
	opkey   bool // read TLSA / OPKEY answers as OPKEY RDATA
	cuts    verifier.CutDiscovery
	timeout time.Duration
	queries []query
}

// cutDiscoveryNames maps the -cut-discovery values to the verifier's modes.
var cutDiscoveryNames = map[string]verifier.CutDiscovery{
	"label":  verifier.CutByLabel,
	"signer": verifier.CutBySigner,
}

type query struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	qtype uint16
}

// line is one output record.
type line struct {
	Query  query            `json:"query"`
	Server string           `json:"server"`
	Error  string           `json:"error,omitempty"`
	Result *verifier.Result `json:"result"`
	OPKEY  *opkeyView       `json:"opkey,omitempty"` // only under -opkey
}

// failed reports whether the line counts against the exit status.
func (l line) failed() bool {
	return l.Error != "" || (l.OPKEY != nil && l.OPKEY.Error != "")
}

// transport is how the queries reach the server (-transport).
type transport string

const (
	transportUDP transport = "udp" // plain DNS: UDP, then TCP on truncation
	transportDoT transport = "dot" // DNS over TLS (RFC 7858)
	transportDoH transport = "doh" // DNS over HTTPS (RFC 8484)
)

// resolveClient is what the clients of the three transports share.
type resolveClient interface {
	Resolve(ctx context.Context, name string, qtype uint16) (resolver.Response, error)
}

// netResolver queries cfg.server over cfg.transport. cfg.timeout bounds
// each validation through the context (see validate), not each attempt.
func netResolver(cfg config) verifier.Resolver {
	return verifier.ResolverFunc(newClient(cfg).Resolve)
}

// newClient builds the client of cfg.transport, aimed at cfg.server
// only, with the CD bit as configured.
func newClient(cfg config) resolveClient {
	switch cfg.transport {
	case transportDoT:
		return dot.NewClient(
			dot.WithServers(cfg.server),
			dot.WithCheckingDisabled(cfg.cd),
		)
	case transportDoH:
		return doh.NewClient(
			doh.WithProviders(cfg.server),
			doh.WithCheckingDisabled(cfg.cd),
		)
	default:
		// UDP with the client's default retransmissions, then TCP on
		// truncation.
		return auth.NewClient(
			auth.WithServers(cfg.server),
			auth.WithCheckingDisabled(cfg.cd),
		)
	}
}

// serverFor normalises server for t: port 53 (udp) or 853 (dot) added
// when none is given; a DoH server must be an https:// URL.
func serverFor(t transport, server string) (string, error) {
	switch t {
	case transportDoT:
		return dot.NormalizeAddr(server), nil
	case transportDoH:
		if !strings.HasPrefix(server, "https://") {
			return "", fmt.Errorf("-transport doh needs an https:// URL as -server, got %q", server)
		}
		return server, nil
	default:
		return auth.NormalizeAddr(server), nil
	}
}

func run(args []string, e env) int {
	cfg, err := parseArgs(args, e.stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		return exitUsage
	}
	v, err := verifier.NewVerifier(
		verifier.WithResolver(e.newResolver(cfg)),
		verifier.WithTrustAnchors(cfg.anchors),
		verifier.WithClock(e.now),
		verifier.WithCutDiscovery(cfg.cuts),
	)
	if err != nil {
		fmt.Fprintln(e.stderr, "dnsview:", err)
		return exitUsage
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetEscapeHTML(false)
	status := exitOK
	for _, q := range cfg.queries {
		l := validate(v, cfg, q)
		if l.failed() {
			status = exitQueryError
		}
		if err := enc.Encode(l); err != nil {
			fmt.Fprintln(e.stderr, "dnsview:", err)
			return exitQueryError
		}
	}
	return status
}

func validate(v *verifier.Verifier, cfg config, q query) line {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
	defer cancel()
	res, err := v.Validate(ctx, q.Name, q.qtype)
	l := line{Query: q, Server: cfg.server, Result: res}
	if err != nil {
		l.Error = err.Error()
	}
	if cfg.opkey {
		l.OPKEY = readOPKEY(res)
	}
	return l
}

// parseArgs reports its own errors (with usage) on stderr.
func parseArgs(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("dnsview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: dnsview -server ADDR [-transport udp|dot|doh] [-type A,AAAA] [-anchors FILE] [-cd] [-opkey] [-cut-discovery label|signer] [-timeout 10s] NAME...")
		fs.PrintDefaults()
	}
	server := fs.String("server", "", "server to query: ip or ip:port (udp), host or host:port (dot), https:// URL (doh) (required)")
	transportName := fs.String("transport", string(transportUDP), "udp (TCP on truncation), dot (DNS over TLS) or doh (DNS over HTTPS)")
	anchorsPath := fs.String("anchors", "", "root trust anchors JSON (default: built-in IANA root anchors)")
	typeList := fs.String("type", "A", "comma-separated RR types; mnemonics or TYPE<n>, any case")
	cd := fs.Bool("cd", false, "set the CD (checking disabled) bit on queries")
	opkey := fs.Bool("opkey", false, "read TLSA answers as OPKEY RDATA (draft-shigeya-dns-opkey); -type defaults to TLSA")
	cutDiscovery := fs.String("cut-discovery", "label", "how to find zone cuts: label (ask for DS at every name) or signer (follow RRSIG signer names)")
	timeout := fs.Duration("timeout", defaultTimeout, "time limit for each query's validation")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if *opkey && !flagSet(fs, "type") {
		*typeList = "TLSA"
	}
	fail := func(err error) (config, error) {
		fmt.Fprintln(stderr, "dnsview:", err)
		fs.Usage()
		return config{}, err
	}
	if *server == "" {
		return fail(errors.New("-server is required"))
	}
	if fs.NArg() == 0 {
		return fail(errors.New("at least one NAME is required"))
	}
	t := transport(*transportName)
	if t != transportUDP && t != transportDoT && t != transportDoH {
		return fail(fmt.Errorf("-transport must be udp, dot or doh, got %q", *transportName))
	}
	normalised, err := serverFor(t, *server)
	if err != nil {
		return fail(err)
	}
	if *timeout <= 0 {
		return fail(fmt.Errorf("-timeout must be positive, got %s", *timeout))
	}
	cuts, ok := cutDiscoveryNames[*cutDiscovery]
	if !ok {
		return fail(fmt.Errorf("-cut-discovery must be label or signer, got %q", *cutDiscovery))
	}
	qtypes, err := parseTypes(*typeList)
	if err != nil {
		return fail(err)
	}
	anchors, err := loadAnchors(*anchorsPath)
	if err != nil {
		return fail(err)
	}
	return config{
		transport: t,
		server:    normalised,
		anchors:   anchors,
		cd:        *cd,
		opkey:     *opkey,
		cuts:      cuts,
		timeout:   *timeout,
		queries:   crossQueries(fs.Args(), qtypes),
	}, nil
}

// flagSet reports whether the flag name was given on the command line.
func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func parseTypes(list string) ([]uint16, error) {
	var out []uint16
	for _, s := range strings.Split(list, ",") {
		t, err := types.StringToRRType(dnsname.AsciiUpper(strings.TrimSpace(s)))
		if err != nil {
			return nil, fmt.Errorf("-type %q: %w", s, err)
		}
		out = append(out, t)
	}
	return out, nil
}

func crossQueries(names []string, qtypes []uint16) []query {
	out := make([]query, 0, len(names)*len(qtypes))
	for _, n := range names {
		for _, t := range qtypes {
			out = append(out, query{Name: n, Type: typeName(t), qtype: t})
		}
	}
	return out
}

func typeName(t uint16) string {
	if s, err := types.RRTypeToString(t); err == nil {
		return s
	}
	return fmt.Sprintf("TYPE%d", t)
}

func loadAnchors(path string) (*dnssec.RootAnchors, error) {
	if path == "" {
		return dnssec.BuiltinRootAnchors(), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("-anchors: %w", err)
	}
	defer f.Close()
	a, err := dnssec.ReadAnchors(f)
	if err != nil {
		return nil, fmt.Errorf("-anchors %s: %w", path, err)
	}
	return a, nil
}
