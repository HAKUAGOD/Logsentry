// The VM lab builds this with "go test -c". No fixture keys, paths or
// transports are part of the distributed verifier.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const mirror = "/run/logsentry-drill/"

func TestMain(m *testing.M) {
	args := os.Args[1:]
	if len(args) == 2 && args[0] == "catalog" {
		data, err := os.ReadFile(mirror + "repo.json")
		var f fixture
		if err == nil {
			err = json.Unmarshal(data, &f)
		}
		if err == nil {
			err = runCatalog(args[1], f)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(args) == 3 && args[0] == "fetch" && candidate.MatchString(args[1]) && platform.MatchString(args[2]) {
		pkg, err := os.ReadFile(mirror + "logsentry-" + strings.Split(args[1], "/")[2] + "-" + args[2] + ".tar.gz")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if _, err = os.Stdout.Write(pkg); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func TestCreateDrill(t *testing.T) {
	if os.Getenv("LOGSENTRY_VM_DRILL") != "1" {
		t.Skip("disposable VM only")
	}
	read := func(name string) []byte { d, err := os.ReadFile(filepath.Join(mirror, name)); must(t, err); return d }
	write := func(name string, d []byte, mode os.FileMode) {
		must(t, os.WriteFile(filepath.Join(mirror, name), d, mode))
	}
	encode := func(v any) []byte { d, e := json.Marshal(v); must(t, e); return d }
	old, next := read("old.json"), read("new.json")
	expiry := time.Now().Add(55 * time.Minute)
	raw, top, snap, stamp, signers := fixtureKeys(t, expiry)
	write("root.json", raw, 0644)
	f := fixture{}
	keys := []string{}
	var priv []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, k, e := ed25519.GenerateKey(rand.Reader)
		must(t, e)
		keys = append(keys, hex.EncodeToString(pub))
		priv = append(priv, k)
	}
	// Only the disposable test process sees the emergency private keys.
	pub, e := hex.DecodeString(strings.TrimSpace(string(read("node.pub"))))
	must(t, e)
	nonce := make([]byte, 16)
	_, e = rand.Read(nonce)
	must(t, e)
	payload := encode(map[string]any{"node_key_id": digest(pub)[:16], "server_id": string(read("server")),
		"source": digest(next), "target": digest(old), "nonce": hex.EncodeToString(nonce),
		"not_before": time.Now().Unix() - 30, "expires": expiry.Unix()})
	var signatures []string
	for _, k := range priv[:2] {
		signatures = append(signatures, hex.EncodeToString(ed25519.Sign(k, append([]byte("LOGSENTRY-ROLLBACK-1\n"), payload...))))
	}
	write("permit.json", encode(map[string]any{"payload": payload, "signatures": signatures}), 0600)
	var r struct {
		SHA    string
		Seq    int `json:"build_seq"`
		Recipe int
	}
	must(t, json.Unmarshal(old, &r))
	name := fmt.Sprintf("candidate/%s/b%d-r%d.json", r.SHA, r.Seq, r.Recipe)
	roles := map[string]*metadata.Metadata[metadata.TargetsType]{"targets": top}
	for path, data := range map[string][]byte{
		"revocations/current.json": []byte("[]"), "stable/current.json": next, name: old,
		"stable/history/" + digest(old) + ".json": old, "emergency/keys.json": encode(keys),
	} {
		role := strings.Split(path, "/")[0]
		if roles[role] == nil {
			roles[role] = metadata.Targets(expiry)
		}
		info, e := metadata.TargetFile().FromBytes(path, data, "sha256")
		must(t, e)
		custom := json.RawMessage("{\"selection\":1}")
		info.Custom = &custom
		roles[role].Signed.Targets[path] = info
		f[origin+"targets/"+filepath.ToSlash(filepath.Dir(path))+"/"+digest(data)+"."+filepath.Base(path)] = data
	}
	for role, doc := range roles {
		for _, key := range signers[role] {
			_, e = doc.Sign(key)
			must(t, e)
		}
		f[origin+"metadata/1."+role+".json"], e = doc.ToBytes(false)
		must(t, e)
		snap.Signed.Meta[role+".json"] = metadata.MetaFile(1)
	}
	_, e = snap.Sign(signers["snapshot"][0])
	must(t, e)
	f[origin+"metadata/1.snapshot.json"], e = snap.ToBytes(false)
	must(t, e)
	_, e = stamp.Sign(signers["timestamp"][0])
	must(t, e)
	f[origin+"metadata/timestamp.json"], e = stamp.ToBytes(false)
	must(t, e)
	write("repo.json", encode(f), 0644)
}
