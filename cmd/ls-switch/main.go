// ls-switch is provisioned out of band. Nothing inside a release replaces it.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

const (
	repo        = "HAKUAGOD/Logsentry"
	origin      = "https://raw.githubusercontent.com/" + repo + "/update-metadata/"
	trust       = "/etc/logsentry/update/"
	maxMetadata = 2 << 20
	maxManifest = 256 << 10
)

var (
	candidate = regexp.MustCompile("^candidate/[0-9a-f]{40}/b[1-9][0-9]{0,15}-r[1-9][0-9]{0,8}$")
	rollback  = regexp.MustCompile("^rollback/[0-9a-f]{64}/[0-9a-f]{32}$")
	platform  = regexp.MustCompile("^(debian-13|ubuntu-(22|24|26)[.]04)-amd64$")
	denied    = errors.New("update verification failed")
)

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return ip.Is4() || netip.MustParsePrefix("2000::/3").Contains(ip)
}

func dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, denied
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	for _, ip := range ips {
		if !public(ip) {
			continue
		}
		if c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, denied
}

func allowed(u *url.URL, host string) bool {
	return u.Scheme == "https" && (u.Host == host || u.Host == host+":443") && u.User == nil && u.Fragment == ""
}

type transport struct{ ctx context.Context }

func retryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 31); err == nil {
		return max(time.Second, time.Duration(seconds)*time.Second)
	}
	if when, err := http.ParseTime(value); err == nil {
		return max(time.Second, when.Sub(now))
	}
	return 0
}

func (t transport) get(raw string, limit int64, asset bool) ([]byte, error) {
	client := http.Client{Transport: &http.Transport{DialContext: dial, DisableCompression: true, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	host := "raw.githubusercontent.com"
	if asset {
		host = "github.com"
	}
	for hops := 0; hops <= 2; {
		req, err := http.NewRequestWithContext(t.ctx, "GET", raw, nil)
		if err != nil || !allowed(req.URL, host) {
			return nil, denied
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, errors.New("download failed")
		}
		if res.StatusCode == 200 {
			defer res.Body.Close()
			if res.ContentLength > limit {
				return nil, denied
			}
			data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
			if err != nil || int64(len(data)) > limit {
				return nil, denied
			}
			return data, nil
		}
		res.Body.Close()
		if res.StatusCode == 429 || res.StatusCode == 503 || res.StatusCode == 403 {
			wait := retryAfter(res.Header.Get("Retry-After"), time.Now())
			if deadline, ok := t.ctx.Deadline(); wait > 0 && ok && time.Until(deadline) > wait {
				select {
				case <-time.After(wait):
					continue
				case <-t.ctx.Done():
					return nil, t.ctx.Err()
				}
			}
		}
		if !asset || (res.StatusCode != 302 && res.StatusCode != 307) {
			return nil, &metadata.ErrDownloadHTTP{StatusCode: res.StatusCode, URL: host}
		}
		hops++
		host = "release-assets.githubusercontent.com"
		raw = res.Header.Get("Location")
	}
	return nil, denied
}

func (t transport) DownloadFile(raw string, limit int64, _ time.Duration) ([]byte, error) {
	if !strings.HasPrefix(raw, origin) || limit <= 0 || limit > maxMetadata {
		return nil, denied
	}
	return t.get(raw, limit, false)
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// Keep the latest rotated root and reject a different document at the same version.
type store string

func (s store) path(role string) string {
	return filepath.Join(string(s), url.PathEscape(role)+".json")
}
func (s store) Load(_ context.Context, role string) ([]byte, error) { return os.ReadFile(s.path(role)) }
func (s store) Persist(ctx context.Context, role string, data []byte) error {
	version := func(b []byte) int64 {
		var doc struct{ Signed struct{ Version int64 } }
		if json.Unmarshal(b, &doc) != nil {
			return 0
		}
		return doc.Signed.Version
	}
	old, err := s.Load(ctx, role)
	if err == nil {
		if digest(old) == digest(data) {
			return nil
		}
		if version(old) >= version(data) {
			return denied
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(string(s), ".metadata-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path(role)); err != nil {
		return err
	}
	if os.PathSeparator != '/' {
		return nil
	}
	dir, err := os.Open(string(s))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// A trusted root with weaker role separation is not a valid LogSentry root.
func policy(u *updater.Updater) error {
	set := u.GetTrustedMetadataSet()
	root := set.Root.Signed
	seen := map[string]bool{}
	check := func(keys map[string]*metadata.Key, ids []string, threshold int, offline bool) bool {
		if (offline && (threshold != 2 || len(ids) != 3)) || threshold < 1 || threshold > len(ids) {
			return false
		}
		for _, id := range ids {
			k := keys[id]
			if k == nil || k.Type != "ed25519" || k.Scheme != "ed25519" {
				return false
			}
			raw, err := hex.DecodeString(k.Value.PublicKey)
			if err != nil || len(raw) != 32 || seen[string(raw)] {
				return false
			}
			seen[string(raw)] = true
		}
		return true
	}
	for _, name := range []string{"root", "targets", "snapshot", "timestamp"} {
		role := root.Roles[name]
		if role == nil || !check(root.Keys, role.KeyIDs, role.Threshold, name == "root" || name == "targets") {
			return denied
		}
	}
	if !root.ConsistentSnapshot || set.Timestamp.Signed.Expires.After(time.Now().Add(time.Hour+time.Minute)) ||
		set.Snapshot.Signed.Expires.After(time.Now().Add(24*time.Hour+time.Minute)) {
		return denied
	}
	top := set.Targets["targets"].Signed
	d := top.Delegations
	if len(top.Targets) != 0 || d == nil || len(d.Roles) != 4 || d.SuccinctRoles != nil {
		return denied
	}
	required := map[string]bool{"stable": true, "revocations": true, "candidate": true, "emergency": true}
	for _, role := range d.Roles {
		if !required[role.Name] || len(role.Paths) == 0 || len(role.PathHashPrefixes) != 0 ||
			!check(d.Keys, role.KeyIDs, role.Threshold, role.Name != "candidate") {
			return denied
		}
		for _, pattern := range role.Paths {
			if !strings.HasPrefix(pattern, role.Name+"/") {
				return denied
			}
		}
		delete(required, role.Name)
	}
	return nil
}

type downloader interface {
	DownloadFile(string, int64, time.Duration) ([]byte, error)
}

func openRepo(cache string, t downloader) (*updater.Updater, error) {
	root, err := os.ReadFile(trust + "root.json")
	if err != nil || len(root) > maxMetadata {
		return nil, denied
	}
	cfg, err := config.New(origin+"metadata", root)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(cache, 0700); err != nil {
		return nil, err
	}
	cfg.MetadataStore = store(cache)
	cfg.LocalTargetsDir = filepath.Join(cache, "targets")
	cfg.RemoteTargetsURL = origin + "targets"
	cfg.TargetsMaxLength = maxMetadata
	cfg.Fetcher = t
	u, err := updater.New(cfg)
	if err != nil {
		return nil, err
	}
	if err = u.Refresh(); err != nil {
		return nil, err
	}
	return u, policy(u)
}

func target(u *updater.Updater, path string) ([]byte, *metadata.TargetFiles, error) {
	info, err := u.GetTargetInfo(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Length < 1 || info.Length > maxManifest || len(info.Hashes["sha256"]) != 32 {
		return nil, nil, denied
	}
	role := u.GetTrustedMetadataSet().Targets[strings.Split(path, "/")[0]]
	if role == nil || role.Signed.Targets[path] == nil || !info.Equal(*role.Signed.Targets[path]) {
		return nil, nil, denied
	}
	_, data, err := u.DownloadTarget(info, "", "")
	return data, info, err
}

// Offline signers sign the exact payload bytes with a distinct domain separator.
func permit(keys, raw []byte) ([]byte, error) {
	var pool []string
	var doc struct {
		Payload    []byte
		Signatures []string
	}
	if json.Unmarshal(keys, &pool) != nil || len(pool) != 3 || json.Unmarshal(raw, &doc) != nil ||
		len(doc.Signatures) > 3 || !json.Valid(doc.Payload) {
		return nil, denied
	}
	seen := map[string]bool{}
	for _, k := range pool {
		key, err := hex.DecodeString(k)
		if err != nil || len(key) != 32 || seen[string(key)] {
			return nil, denied
		}
		seen[string(key)] = true
	}
	count := 0
	for k := range seen {
		for _, s := range doc.Signatures {
			sig, err := hex.DecodeString(s)
			if err == nil && ed25519.Verify([]byte(k), append([]byte("LOGSENTRY-ROLLBACK-1\n"), doc.Payload...), sig) {
				count++
				break
			}
		}
	}
	if count < 2 {
		return nil, denied
	}
	return doc.Payload, nil
}

func catalog(u *updater.Updater, selector string) error {
	disabled, _, err := target(u, "revocations/current.json")
	if err != nil {
		return err
	}
	out := map[string]any{"disabled": json.RawMessage(disabled)}
	var path string
	switch {
	case selector == "stable":
		path = "stable/current.json"
	case selector == "revocations":
		return json.NewEncoder(os.Stdout).Encode(out)
	case candidate.MatchString(selector):
		path = selector + ".json"
	case rollback.MatchString(selector):
		parts := strings.Split(selector, "/")
		path = "stable/history/" + parts[1] + ".json"
		keys, _, err := target(u, "emergency/keys.json")
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(trust + "permits/" + parts[2] + ".json")
		if err != nil || len(raw) > 16384 {
			return denied
		}
		payload, err := permit(keys, raw)
		if err != nil {
			return err
		}
		out["permit"] = json.RawMessage(payload)
		out["permit_sha256"] = digest(payload)
	default:
		return denied
	}
	data, info, err := target(u, path)
	if err != nil {
		return err
	}
	var custom struct{ Selection int64 }
	if info.Custom == nil || json.Unmarshal(*info.Custom, &custom) != nil || custom.Selection < 1 {
		return denied
	}
	out["selection"] = custom.Selection
	out["manifest_sha256"] = digest(data)
	out["release"] = json.RawMessage(data)
	return json.NewEncoder(os.Stdout).Encode(out)
}

func run(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	t := transport{ctx}
	if len(args) == 3 && args[0] == "fetch" && candidate.MatchString(args[1]) && platform.MatchString(args[2]) {
		parts := strings.Split(args[1], "/")
		tag := "build-" + parts[2][1:] + "-" + parts[1]
		asset := "logsentry-" + parts[2] + "-" + args[2] + ".tar.gz"
		data, err := t.get("https://github.com/"+repo+"/releases/download/"+tag+"/"+asset, 64<<20, true)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	if len(args) != 2 || args[0] != "catalog" {
		return denied
	}
	return runCatalog(args[1], t)
}

func runCatalog(selector string, t downloader) error {
	me, err := user.Current()
	if err != nil {
		return err
	}
	base := map[string]string{"root": "logsentry-update", "logsentry-gateway": "logsentry-gateway", "logsentry-fetch": "logsentry-fetch"}[me.Username]
	if base == "" {
		return denied
	}
	u, err := openRepo("/var/lib/"+base+"/tuf", t)
	if err != nil {
		return err
	}
	return catalog(u, selector)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ls-switch:", err)
		os.Exit(1)
	}
}
