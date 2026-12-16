package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func TestOrigin(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:10.0.1.1", "198.18.0.1", "169.254.169.254", "fc00::1", "2001:db8::1"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	if !public(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public address rejected")
	}
	for _, raw := range []string{"http://github.com", "https://user@github.com", "https://github.com:444", "https://github.com.invalid"} {
		u, err := url.Parse(raw)
		must(t, err)
		if allowed(u, "github.com") {
			t.Fatal(raw)
		}
	}
}

func TestEmergencyThreshold(t *testing.T) {
	payload := []byte("{\"nonce\":\"one\"}")
	var keys, sigs []string
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		keys = append(keys, hex.EncodeToString(pub))
		sigs = append(sigs, hex.EncodeToString(ed25519.Sign(priv, append([]byte("LOGSENTRY-ROLLBACK-1\n"), payload...))))
	}
	k, _ := json.Marshal(keys)
	for i, set := range [][]string{sigs[:1], {sigs[0], sigs[0]}, sigs[1:]} {
		raw, _ := json.Marshal(map[string]any{"payload": payload, "signatures": set})
		_, err := permit(k, raw)
		if (err == nil) != (i == 2) {
			t.Fatalf("set %d: %v", i, err)
		}
	}
	raw, _ := json.Marshal(map[string]any{"payload": []byte("{}"), "signatures": sigs})
	if _, err := permit(k, raw); err == nil {
		t.Fatal("changed permit accepted")
	}
}

type fixture map[string][]byte

func (f fixture) DownloadFile(path string, limit int64, _ time.Duration) ([]byte, error) {
	data, ok := f[path]
	if !ok {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: 404, URL: path}
	}
	if int64(len(data)) > limit {
		return nil, denied
	}
	return data, nil
}

func TestRetryAfter(t *testing.T) {
	now := time.Unix(1234, 0).UTC()
	if retryAfter("5", now) != 5*time.Second || retryAfter("bad", now) != 0 ||
		retryAfter("Thu, 01 Jan 1970 00:20:40 GMT", now) != 6*time.Second {
		t.Fatal("Retry-After")
	}
}

func fixtureKeys(t *testing.T, expiry time.Time) ([]byte, *metadata.Metadata[metadata.TargetsType], *metadata.Metadata[metadata.SnapshotType], *metadata.Metadata[metadata.TimestampType], map[string][]signature.Signer) {
	root, top, snap, stamp := metadata.Root(expiry), metadata.Targets(expiry), metadata.Snapshot(expiry), metadata.Timestamp(expiry)
	top.Signed.Delegations = &metadata.Delegations{Keys: map[string]*metadata.Key{}}
	signers := map[string][]signature.Signer{}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp", "stable", "emergency", "candidate", "revocations"} {
		count := 3
		if role == "timestamp" || role == "snapshot" || role == "candidate" {
			count = 1
		}
		threshold := min(count, 2)
		if r := root.Signed.Roles[role]; r != nil {
			r.Threshold = threshold
		} else {
			d := top.Signed.Delegations
			paths := []string{role + "/*"}
			if role == "stable" {
				paths = append(paths, "stable/history/*.json")
			}
			if role == "candidate" {
				paths = []string{"candidate/*/*.json"}
			}
			d.Roles = append(d.Roles, metadata.DelegatedRole{Name: role, Paths: paths, Threshold: threshold})
		}
		for i := 0; i < count; i++ {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			must(t, err)
			key, err := metadata.KeyFromPublicKey(pub)
			must(t, err)
			if root.Signed.Roles[role] != nil {
				must(t, root.Signed.AddKey(key, role))
			} else {
				must(t, top.Signed.AddKey(key, role))
			}
			signer, err := signature.LoadSigner(priv, 0)
			must(t, err)
			if i < threshold {
				signers[role] = append(signers[role], signer)
			}
		}
	}
	for _, signer := range signers["root"] {
		_, err := root.Sign(signer)
		must(t, err)
	}
	raw, err := root.ToBytes(false)
	must(t, err)
	return raw, top, snap, stamp, signers
}

func TestSignedDirectory(t *testing.T) {
	f := fixture{}
	expiry := time.Now().Add(30 * time.Minute)
	raw, top, snap, stamp, signers := fixtureKeys(t, expiry)
	cfg, err := config.New(origin+"metadata", raw)
	must(t, err)
	cache := store(t.TempDir())
	cfg.MetadataStore = cache
	cfg.LocalTargetsDir = filepath.Join(string(cache), "targets")
	cfg.RemoteTargetsURL = origin + "targets"
	cfg.Fetcher = f
	stable := metadata.Targets(expiry)
	path := "stable/current.json"
	data := []byte("{\"schema\":1}")
	info, err := metadata.TargetFile().FromBytes(path, data, "sha256")
	must(t, err)
	custom := json.RawMessage("{\"selection\":1}")
	info.Custom = &custom
	stable.Signed.Targets[path] = info
	asset := origin + "targets/stable/" + digest(data) + ".current.json"
	f[asset] = data
	for role, m := range map[string]*metadata.Metadata[metadata.TargetsType]{"targets": top, "stable": stable} {
		for _, signer := range signers[role] {
			_, err := m.Sign(signer)
			must(t, err)
		}
		blob, err := m.ToBytes(false)
		must(t, err)
		f[origin+"metadata/1."+role+".json"] = blob
		snap.Signed.Meta[role+".json"] = metadata.MetaFile(1)
	}
	_, err = snap.Sign(signers["snapshot"][0])
	must(t, err)
	f[origin+"metadata/1.snapshot.json"], err = snap.ToBytes(false)
	must(t, err)
	_, err = stamp.Sign(signers["timestamp"][0])
	must(t, err)
	f[origin+"metadata/timestamp.json"], err = stamp.ToBytes(false)
	must(t, err)
	for i := 0; i < 2; i++ {
		u, err := updater.New(cfg)
		must(t, err)
		must(t, u.Refresh())
		must(t, policy(u))
		_, _, err = target(u, path)
		must(t, err)
		f[asset] = []byte("bad")
		if _, _, e := target(u, path); e == nil {
			t.Fatal("corrupted target accepted")
		}
		f[asset] = data
	}
	if err = cache.Persist(context.Background(), "root", []byte("{\"signed\":{\"version\":1}}")); err == nil {
		t.Fatal("reused version")
	}
	if err = os.Remove(cache.path("stable")); err != nil {
		t.Fatal(err)
	}
	stable.Signatures = stable.Signatures[:1]
	f[origin+"metadata/1.stable.json"], err = stable.ToBytes(false)
	must(t, err)
	u, err := updater.New(cfg)
	must(t, err)
	must(t, u.Refresh())
	if _, _, e := target(u, path); e == nil {
		t.Fatal("single signer threshold bypass")
	}
}
