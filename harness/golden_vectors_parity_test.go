package harness

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/multirepo"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

type goldenFile struct {
	SchemaVersion    string         `json:"schema_version"`
	TargetRepo       string         `json:"target_repo"`
	TargetVersion    string         `json:"target_version"`
	TargetCommit     string         `json:"target_commit"`
	FamilyCount      int            `json:"family_count"`
	VectorsPerFamily int            `json:"vectors_per_family"`
	TotalVectors     int            `json:"total_vectors"`
	Vectors          []goldenVector `json:"vectors"`
}

type goldenVector struct {
	ID       string         `json:"id"`
	Family   string         `json:"family"`
	Advisory string         `json:"advisory"`
	Label    string         `json:"label"`
	Expected bool           `json:"expected"`
	Params   map[string]any `json:"params"`
}

type parityRow struct {
	ID      string `json:"id"`
	Family  string `json:"family"`
	Label   string `json:"label"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
	Detail  string `json:"detail"`
}

type parityReport struct {
	Layer          string                    `json:"layer"`
	TotalVectors   int                       `json:"total_vectors"`
	CheckedVectors int                       `json:"checked_vectors"`
	AgreedVectors  int                       `json:"agreed_vectors"`
	AgreementRate  float64                   `json:"agreement_rate"`
	PearsonR       float64                   `json:"pearson_r"`
	IntegerGateOK  bool                      `json:"integer_gate_20agr_ge_17tot"`
	PerFamily      map[string]map[string]int `json:"per_family"`
	Rows           []parityRow               `json:"rows"`
}

type keyBundle struct {
	signer signature.Signer
	tufKey *metadata.Key
	keyID  string
}

func genECDSABundle(t *testing.T) keyBundle {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("SETUP_ERROR: generate ECDSA key: %v", err)
	}
	sv, err := signature.LoadECDSASignerVerifier(priv, crypto.SHA256)
	if err != nil {
		t.Fatalf("SETUP_ERROR: load ECDSA signer: %v", err)
	}
	tk, err := metadata.KeyFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("SETUP_ERROR: KeyFromPublicKey ECDSA: %v", err)
	}
	kid, err := tk.ID()
	if err != nil {
		t.Fatalf("SETUP_ERROR: ECDSA key ID: %v", err)
	}
	return keyBundle{signer: sv, tufKey: tk, keyID: kid}
}

func genEd25519Bundle(t *testing.T) keyBundle {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("SETUP_ERROR: generate Ed25519 key: %v", err)
	}
	sv, err := signature.LoadED25519SignerVerifier(priv)
	if err != nil {
		t.Fatalf("SETUP_ERROR: load Ed25519 signer: %v", err)
	}
	tk, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatalf("SETUP_ERROR: KeyFromPublicKey Ed25519: %v", err)
	}
	kid, err := tk.ID()
	if err != nil {
		t.Fatalf("SETUP_ERROR: Ed25519 key ID: %v", err)
	}
	return keyBundle{signer: sv, tufKey: tk, keyID: kid}
}

func makeAliasKey(t *testing.T, base *metadata.Key, compatType bool, extraTag string) (*metadata.Key, string) {
	t.Helper()
	k := &metadata.Key{
		Type:   base.Type,
		Scheme: base.Scheme,
		Value:  metadata.KeyVal{PublicKey: base.Value.PublicKey},
	}
	if compatType {
		k.Type = metadata.KeyTypeECDSA_SHA2_P256_COMPAT
	}
	if extraTag != "" {
		k.UnrecognizedFields = map[string]any{"x-alias": extraTag}
	}
	kid, err := k.ID()
	if err != nil {
		t.Fatalf("SETUP_ERROR: alias key ID: %v", err)
	}
	return k, kid
}

type memFetcher struct {
	files map[string][]byte
}

func (f *memFetcher) DownloadFile(urlPath string, maxLength int64, _ time.Duration) ([]byte, error) {
	for suffix, data := range f.files {
		if strings.HasSuffix(urlPath, suffix) {
			if int64(len(data)) > maxLength {
				return nil, &metadata.ErrDownloadLengthMismatch{Msg: "too large"}
			}
			return data, nil
		}
	}
	return nil, &metadata.ErrDownloadHTTP{StatusCode: 404, URL: urlPath}
}

func paramString(p map[string]any, k string) string {
	v, _ := p[k].(string)
	return v
}

func paramBool(p map[string]any, k string) bool {
	v, _ := p[k].(bool)
	return v
}

func paramInt(p map[string]any, k string) int {
	v, _ := p[k].(float64)
	return int(v)
}

func computePearsonR(xs, ys []int) float64 {
	n := len(xs)
	if n == 0 || n != len(ys) {
		return 0.0
	}
	var sumX, sumY float64
	for i := range n {
		sumX += float64(xs[i])
		sumY += float64(ys[i])
	}
	mx := sumX / float64(n)
	my := sumY / float64(n)
	var num, dx, dy float64
	for i := range n {
		vx := float64(xs[i]) - mx
		vy := float64(ys[i]) - my
		num += vx * vy
		dx += vx * vx
		dy += vy * vy
	}
	if dx == 0 || dy == 0 {
		return 0.0
	}
	return math.Round((num/math.Sqrt(dx*dy))*1e6) / 1e6
}

func evalFamily1Live(t *testing.T, v goldenVector) (bool, string) {
	t.Helper()
	delegator := paramString(v.Params, "delegator")
	roleName := paramString(v.Params, "role_name")
	roleExists := paramBool(v.Params, "role_exists")
	keyCount := paramInt(v.Params, "key_count")
	threshold := paramInt(v.Params, "threshold")
	validSigs := paramInt(v.Params, "valid_sigs")

	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	bundles := make([]keyBundle, keyCount)
	keyIDs := make([]string, keyCount)
	for i := range keyCount {
		bundles[i] = genEd25519Bundle(t)
		keyIDs[i] = bundles[i].keyID
	}

	switch delegator {
	case "root":
		root := metadata.Root(exp)
		for _, b := range bundles {
			root.Signed.Keys[b.keyID] = b.tufKey
		}
		if roleExists {
			root.Signed.Roles[roleName] = &metadata.Role{
				KeyIDs:    keyIDs,
				Threshold: threshold,
			}
		} else {
			delete(root.Signed.Roles, roleName)
		}
		var delegated any
		switch roleName {
		case metadata.ROOT:
			d := metadata.Root(exp)
			for i := 0; i < validSigs && i < len(bundles); i++ {
				if _, err := d.Sign(bundles[i].signer); err != nil {
					t.Fatalf("SETUP_ERROR: sign root: %v", err)
				}
			}
			delegated = d
		case metadata.TIMESTAMP:
			d := metadata.Timestamp(exp)
			for i := 0; i < validSigs && i < len(bundles); i++ {
				if _, err := d.Sign(bundles[i].signer); err != nil {
					t.Fatalf("SETUP_ERROR: sign timestamp: %v", err)
				}
			}
			delegated = d
		case metadata.SNAPSHOT:
			d := metadata.Snapshot(exp)
			for i := 0; i < validSigs && i < len(bundles); i++ {
				if _, err := d.Sign(bundles[i].signer); err != nil {
					t.Fatalf("SETUP_ERROR: sign snapshot: %v", err)
				}
			}
			delegated = d
		default:
			d := metadata.Targets(exp)
			for i := 0; i < validSigs && i < len(bundles); i++ {
				if _, err := d.Sign(bundles[i].signer); err != nil {
					t.Fatalf("SETUP_ERROR: sign targets: %v", err)
				}
			}
			delegated = d
		}
		err := root.VerifyDelegate(roleName, delegated)
		if err != nil {
			return false, err.Error()
		}
		return true, "ok"

	case "targets_standard":
		parent := metadata.Targets(exp)
		keys := map[string]*metadata.Key{}
		for _, b := range bundles {
			keys[b.keyID] = b.tufKey
		}
		roles := []metadata.DelegatedRole{}
		if roleExists {
			roles = append(roles, metadata.DelegatedRole{
				Name:      roleName,
				KeyIDs:    keyIDs,
				Threshold: threshold,
				Paths:     []string{"*"},
			})
		}
		parent.Signed.Delegations = &metadata.Delegations{
			Keys:  keys,
			Roles: roles,
		}
		child := metadata.Targets(exp)
		for i := 0; i < validSigs && i < len(bundles); i++ {
			if _, err := child.Sign(bundles[i].signer); err != nil {
				t.Fatalf("SETUP_ERROR: sign child targets: %v", err)
			}
		}
		err := parent.VerifyDelegate(roleName, child)
		if err != nil {
			return false, err.Error()
		}
		return true, "ok"

	case "targets_succinct":
		parent := metadata.Targets(exp)
		keys := map[string]*metadata.Key{}
		for _, b := range bundles {
			keys[b.keyID] = b.tufKey
		}
		parent.Signed.Delegations = &metadata.Delegations{
			Keys: keys,
			SuccinctRoles: &metadata.SuccinctRoles{
				KeyIDs:     keyIDs,
				Threshold:  threshold,
				BitLength:  2,
				NamePrefix: "bin",
			},
		}
		child := metadata.Targets(exp)
		for i := 0; i < validSigs && i < len(bundles); i++ {
			if _, err := child.Sign(bundles[i].signer); err != nil {
				t.Fatalf("SETUP_ERROR: sign succinct child: %v", err)
			}
		}
		err := parent.VerifyDelegate(roleName, child)
		if err != nil {
			return false, err.Error()
		}
		return true, "ok"
	default:
		t.Fatalf("SETUP_ERROR: unknown delegator %q", delegator)
		return false, "unknown"
	}
}

func evalFamily2Live(t *testing.T, v goldenVector) (bool, string) {
	t.Helper()
	scen := paramString(v.Params, "scenario")
	threshold := paramInt(v.Params, "threshold")
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	root := metadata.Root(exp)
	targets := metadata.Targets(exp)

	signWith := func(b keyBundle) metadata.Signature {
		sig, err := targets.Sign(b.signer)
		if err != nil {
			t.Fatalf("SETUP_ERROR: sign targets: %v", err)
		}
		return *sig
	}

	var roleKeyIDs []string
	switch scen {
	case "ed25519_1of1":
		k1 := genEd25519Bundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		roleKeyIDs = []string{k1.keyID}
		signWith(k1)
	case "ecdsa_1of1":
		k1 := genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		roleKeyIDs = []string{k1.keyID}
		signWith(k1)
	case "ecdsa_1of2":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID}
		signWith(k1)
	case "ecdsa_2of2":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID}
		signWith(k1)
		signWith(k2)
	case "mixed_2of2":
		k1, k2 := genEd25519Bundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID}
		signWith(k1)
		signWith(k2)
	case "ecdsa_2of3":
		k1, k2, k3 := genECDSABundle(t), genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		root.Signed.Keys[k3.keyID] = k3.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID, k3.keyID}
		signWith(k1)
		signWith(k3)
	case "ecdsa_3of3":
		k1, k2, k3 := genECDSABundle(t), genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		root.Signed.Keys[k3.keyID] = k3.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID, k3.keyID}
		signWith(k1)
		signWith(k2)
		signWith(k3)
	case "alias_plus_second_key":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		aKey, aID := makeAliasKey(t, k1.tufKey, true, "")
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[aID] = aKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, aID, k2.keyID}
		s1 := signWith(k1)
		signWith(k2)
		targets.Signatures = append(targets.Signatures, metadata.Signature{KeyID: aID, Signature: s1.Signature})
	case "bad_plus_good_t1":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID}
		signWith(k2)
		targets.Signatures = append(targets.Signatures, metadata.Signature{KeyID: k1.keyID, Signature: []byte{0x01, 0x02, 0x03}})
	case "one_bad_two_good_t2":
		k1, k2, k3 := genECDSABundle(t), genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		root.Signed.Keys[k3.keyID] = k3.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID, k3.keyID}
		signWith(k2)
		signWith(k3)
		targets.Signatures = append(targets.Signatures, metadata.Signature{KeyID: k1.keyID, Signature: []byte{0xde, 0xad}})
	case "same_ecdsa_2keyids_t2":
		k1 := genECDSABundle(t)
		aKey, aID := makeAliasKey(t, k1.tufKey, true, "")
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[aID] = aKey
		roleKeyIDs = []string{k1.keyID, aID}
		s1 := signWith(k1)
		targets.Signatures = append(targets.Signatures, metadata.Signature{KeyID: aID, Signature: s1.Signature})
	case "same_ecdsa_3keyids_t2":
		k1 := genECDSABundle(t)
		aKey1, aID1 := makeAliasKey(t, k1.tufKey, true, "")
		aKey2, aID2 := makeAliasKey(t, k1.tufKey, false, "dup-3")
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[aID1] = aKey1
		root.Signed.Keys[aID2] = aKey2
		roleKeyIDs = []string{k1.keyID, aID1, aID2}
		s1 := signWith(k1)
		targets.Signatures = append(targets.Signatures,
			metadata.Signature{KeyID: aID1, Signature: s1.Signature},
			metadata.Signature{KeyID: aID2, Signature: s1.Signature},
		)
	case "two_pub_three_id_t3":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		aKey, aID := makeAliasKey(t, k1.tufKey, true, "")
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[aID] = aKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, aID, k2.keyID}
		s1 := signWith(k1)
		signWith(k2)
		targets.Signatures = append(targets.Signatures, metadata.Signature{KeyID: aID, Signature: s1.Signature})
	case "same_ed25519_2keyids_t2":
		k1 := genEd25519Bundle(t)
		aKey, aID := makeAliasKey(t, k1.tufKey, false, "ed-alias")
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[aID] = aKey
		roleKeyIDs = []string{k1.keyID, aID}
		s1 := signWith(k1)
		targets.Signatures = append(targets.Signatures, metadata.Signature{KeyID: aID, Signature: s1.Signature})
	case "short_quorum_1of2_t2":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID}
		signWith(k1)
	case "dup_sig_keyid_2x_t1":
		k1 := genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		roleKeyIDs = []string{k1.keyID}
		s1 := signWith(k1)
		targets.Signatures = append(targets.Signatures, s1)
	case "dup_sig_keyid_3x_t2":
		k1 := genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		roleKeyIDs = []string{k1.keyID}
		s1 := signWith(k1)
		targets.Signatures = append(targets.Signatures, s1, s1)
	case "distinct_plus_dup_sig":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID}
		s1 := signWith(k1)
		signWith(k2)
		targets.Signatures = append(targets.Signatures, s1)
	case "one_forged_t2":
		k1, k2 := genECDSABundle(t), genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		root.Signed.Keys[k2.keyID] = k2.tufKey
		roleKeyIDs = []string{k1.keyID, k2.keyID}
		signWith(k1)
		targets.Signatures = append(targets.Signatures, metadata.Signature{KeyID: k2.keyID, Signature: []byte{0xba, 0xad}})
	case "unknown_role_keyid":
		k1 := genECDSABundle(t)
		root.Signed.Keys[k1.keyID] = k1.tufKey
		roleKeyIDs = []string{k1.keyID, "0000000000000000000000000000000000000000000000000000000000000099"}
		signWith(k1)
	default:
		t.Fatalf("SETUP_ERROR: unknown family2 scenario %q", scen)
	}

	root.Signed.Roles[metadata.TARGETS] = &metadata.Role{
		KeyIDs:    roleKeyIDs,
		Threshold: threshold,
	}
	err := root.VerifyDelegate(metadata.TARGETS, targets)
	if err != nil {
		return false, err.Error()
	}
	return true, "ok"
}

func makeSignedRoot(t *testing.T, ver int64, exp time.Time, rKey, tsKey, snKey, tgKey keyBundle) (*metadata.Metadata[metadata.RootType], []byte) {
	t.Helper()
	r := metadata.Root(exp)
	r.Signed.Version = ver
	for _, pair := range []struct {
		role string
		kb   keyBundle
	}{
		{metadata.ROOT, rKey},
		{metadata.TIMESTAMP, tsKey},
		{metadata.SNAPSHOT, snKey},
		{metadata.TARGETS, tgKey},
	} {
		if err := r.Signed.AddKey(pair.kb.tufKey, pair.role); err != nil {
			t.Fatalf("SETUP_ERROR: root AddKey %s: %v", pair.role, err)
		}
	}
	if _, err := r.Sign(rKey.signer); err != nil {
		t.Fatalf("SETUP_ERROR: sign root: %v", err)
	}
	b, err := r.ToBytes(false)
	if err != nil {
		t.Fatalf("SETUP_ERROR: root ToBytes: %v", err)
	}
	return r, b
}

func makeSignedTimestamp(t *testing.T, ver, snapVer int64, exp time.Time, tsKey keyBundle) []byte {
	t.Helper()
	ts := metadata.Timestamp(exp)
	ts.Signed.Version = ver
	ts.Signed.Meta["snapshot.json"] = metadata.MetaFile(snapVer)
	if _, err := ts.Sign(tsKey.signer); err != nil {
		t.Fatalf("SETUP_ERROR: sign timestamp: %v", err)
	}
	b, err := ts.ToBytes(false)
	if err != nil {
		t.Fatalf("SETUP_ERROR: timestamp ToBytes: %v", err)
	}
	return b
}

func makeSignedSnapshot(t *testing.T, ver, targetsVer int64, exp time.Time, snKey keyBundle) []byte {
	t.Helper()
	sn := metadata.Snapshot(exp)
	sn.Signed.Version = ver
	sn.Signed.Meta["targets.json"] = metadata.MetaFile(targetsVer)
	if _, err := sn.Sign(snKey.signer); err != nil {
		t.Fatalf("SETUP_ERROR: sign snapshot: %v", err)
	}
	b, err := sn.ToBytes(false)
	if err != nil {
		t.Fatalf("SETUP_ERROR: snapshot ToBytes: %v", err)
	}
	return b
}

func makeSignedTargets(t *testing.T, ver int64, exp time.Time, tgKey keyBundle) []byte {
	t.Helper()
	tg := metadata.Targets(exp)
	tg.Signed.Version = ver
	if _, err := tg.Sign(tgKey.signer); err != nil {
		t.Fatalf("SETUP_ERROR: sign targets: %v", err)
	}
	b, err := tg.ToBytes(false)
	if err != nil {
		t.Fatalf("SETUP_ERROR: targets ToBytes: %v", err)
	}
	return b
}

func evalFamily3Live(t *testing.T, v goldenVector) (bool, string) {
	t.Helper()
	op := paramString(v.Params, "op")
	hasPrev := paramBool(v.Params, "has_prev")
	prevR := int64(paramInt(v.Params, "prev_role_ver"))
	newR := int64(paramInt(v.Params, "new_role_ver"))
	prevM := int64(paramInt(v.Params, "prev_meta_ver"))
	newM := int64(paramInt(v.Params, "new_meta_ver"))
	tsSnapVer := int64(paramInt(v.Params, "ts_snap_ver"))
	refSec := int64(paramInt(v.Params, "ref_time"))
	expSec := int64(paramInt(v.Params, "expires"))

	epoch := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	refTime := epoch.Add(time.Duration(refSec) * time.Second)
	expTime := epoch.Add(time.Duration(expSec) * time.Second)
	freshExp := epoch.Add(time.Duration(refSec+7200) * time.Second)

	rKey := genEd25519Bundle(t)
	tsKey := genEd25519Bundle(t)
	snKey := genEd25519Bundle(t)
	tgKey := genEd25519Bundle(t)

	initRootVer := int64(1)
	if op == "update_root" {
		initRootVer = prevR
	}
	_, rootBytes := makeSignedRoot(t, initRootVer, freshExp, rKey, tsKey, snKey, tgKey)
	tm, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: trustedmetadata.New: %v", err)
	}
	tm.RefTime = refTime

	switch op {
	case "update_root":
		_, nextRootBytes := makeSignedRoot(t, newR, expTime, rKey, tsKey, snKey, tgKey)
		_, err = tm.UpdateRoot(nextRootBytes)
	case "update_timestamp":
		if hasPrev {
			prevTs := makeSignedTimestamp(t, prevR, prevM, freshExp, tsKey)
			if _, err = tm.UpdateTimestamp(prevTs); err != nil {
				t.Fatalf("SETUP_ERROR: load initial timestamp: %v", err)
			}
		}
		nextTs := makeSignedTimestamp(t, newR, newM, expTime, tsKey)
		_, err = tm.UpdateTimestamp(nextTs)
	case "update_snapshot":
		tsVer := int64(1)
		if hasPrev {
			ts1 := makeSignedTimestamp(t, tsVer, prevR, freshExp, tsKey)
			if _, err = tm.UpdateTimestamp(ts1); err != nil {
				t.Fatalf("SETUP_ERROR: load ts1: %v", err)
			}
			sn1 := makeSignedSnapshot(t, prevR, prevM, freshExp, snKey)
			if _, err = tm.UpdateSnapshot(sn1, false); err != nil {
				t.Fatalf("SETUP_ERROR: load sn1: %v", err)
			}
			// Advance trusted timestamp to authorize the candidate snapshot version.
			ts2 := makeSignedTimestamp(t, tsVer+1, tsSnapVer, freshExp, tsKey)
			tm2, err2 := trustedmetadata.New(rootBytes)
			if err2 != nil {
				t.Fatalf("SETUP_ERROR: tm2: %v", err2)
			}
			tm2.RefTime = refTime
			if _, err2 = tm2.UpdateTimestamp(ts2); err2 != nil {
				t.Fatalf("SETUP_ERROR: tm2 ts2: %v", err2)
			}
			// Seed previously trusted snapshot into tm2 (as Updater loads local cached snapshot before remote update).
			tm2.Snapshot = tm.Snapshot
			tm = tm2
		} else {
			ts1 := makeSignedTimestamp(t, tsVer, tsSnapVer, freshExp, tsKey)
			if _, err = tm.UpdateTimestamp(ts1); err != nil {
				t.Fatalf("SETUP_ERROR: load ts for snapshot: %v", err)
			}
		}
		candSn := makeSignedSnapshot(t, newR, newM, expTime, snKey)
		_, err = tm.UpdateSnapshot(candSn, false)
	case "update_targets":
		ts1 := makeSignedTimestamp(t, 1, 1, freshExp, tsKey)
		if _, err = tm.UpdateTimestamp(ts1); err != nil {
			t.Fatalf("SETUP_ERROR: load ts for targets: %v", err)
		}
		sn1 := makeSignedSnapshot(t, 1, prevR, freshExp, snKey)
		if _, err = tm.UpdateSnapshot(sn1, false); err != nil {
			t.Fatalf("SETUP_ERROR: load sn for targets: %v", err)
		}
		candTg := makeSignedTargets(t, newR, expTime, tgKey)
		_, err = tm.UpdateTargets(candTg)
	default:
		t.Fatalf("SETUP_ERROR: unknown family3 op %q", op)
	}

	if err != nil {
		return false, err.Error()
	}
	return true, "ok"
}

func evalFamily4Live(t *testing.T, v goldenVector) (bool, string) {
	t.Helper()
	kind := paramString(v.Params, "kind")
	payload := paramString(v.Params, "payload")
	pathVal := paramString(v.Params, "path_value")
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	rKey := genEd25519Bundle(t)
	tsKey := genEd25519Bundle(t)
	snKey := genEd25519Bundle(t)
	tgKey := genEd25519Bundle(t)
	_, rootBytes := makeSignedRoot(t, 1, exp, rKey, tsKey, snKey, tgKey)

	switch kind {
	case "parse_and_repo":
		var parseErr error
		panicked := false
		func() {
			defer func() {
				if r := recover(); r != nil {
					panicked = true
					parseErr = fmt.Errorf("panic: %v", r)
				}
			}()
			switch payload {
			case "root":
				_, parseErr = metadata.Root().FromBytes(rootBytes)
			case "timestamp":
				_, parseErr = metadata.Timestamp().FromBytes(makeSignedTimestamp(t, 1, 1, exp, tsKey))
			case "snapshot":
				_, parseErr = metadata.Snapshot().FromBytes(makeSignedSnapshot(t, 1, 1, exp, snKey))
			case "targets":
				_, parseErr = metadata.Targets().FromBytes(makeSignedTargets(t, 1, exp, tgKey))
			default:
				_, parseErr = metadata.Root().FromBytes([]byte(payload))
			}
		}()
		if panicked {
			// Crash must NEVER be masked as a clean reject; flip verdict against expected.
			return !v.Expected, "UNEXPECTED_PANIC: " + parseErr.Error()
		}
		if parseErr != nil {
			return false, parseErr.Error()
		}

		// Live multirepo.NewConfig validates repoName via validateRepoName.
		mapDoc := map[string]any{
			"repositories": map[string][]string{
				pathVal: {"https://example.invalid/meta"},
			},
			"mapping": []map[string]any{
				{
					"paths":        []string{"*"},
					"repositories": []string{pathVal},
					"threshold":    1,
					"terminating":  true,
				},
			},
		}
		mapBytes, err := json.Marshal(mapDoc)
		if err != nil {
			t.Fatalf("SETUP_ERROR: marshal multirepo map: %v", err)
		}
		_, cfgErr := multirepo.NewConfig(mapBytes, map[string][]byte{pathVal: rootBytes})
		if cfgErr != nil {
			return false, cfgErr.Error()
		}
		return true, "ok"

	case "deleg_role":
		if err := metadata.ValidateDelegatedRoleName(payload); err != nil {
			return false, err.Error()
		}
		mapDoc := map[string]any{
			"repositories": map[string][]string{
				pathVal: {"https://example.invalid/meta"},
			},
			"mapping": []map[string]any{},
		}
		mapBytes, err := json.Marshal(mapDoc)
		if err != nil {
			t.Fatalf("SETUP_ERROR: marshal deleg_role map: %v", err)
		}
		if _, err := multirepo.NewConfig(mapBytes, map[string][]byte{pathVal: rootBytes}); err != nil {
			return false, err.Error()
		}
		return true, "ok"

	case "target_cache":
		tmpBase := t.TempDir()
		metaDir := filepath.Join(tmpBase, "meta")
		targetsDir := filepath.Join(tmpBase, "nested", "sub", "targets_cache")
		cfg, err := config.New("https://example.invalid/meta", rootBytes)
		if err != nil {
			t.Fatalf("SETUP_ERROR: config.New: %v", err)
		}
		cfg.LocalMetadataDir = metaDir
		cfg.LocalTargetsDir = targetsDir
		cfg.PrefixTargetsWithHash = false
		content := []byte("verified-target-bytes-" + pathVal)
		sum := sha256.Sum256(content)
		cfg.Fetcher = &memFetcher{files: map[string][]byte{pathVal: content}}
		up, err := updater.New(cfg)
		if err != nil {
			t.Fatalf("SETUP_ERROR: updater.New: %v", err)
		}
		tf := &metadata.TargetFiles{
			Length: int64(len(content)),
			Hashes: metadata.Hashes{"sha256": sum[:]},
			Path:   pathVal,
		}
		writtenPath, _, err := up.DownloadTarget(tf, "", "https://example.invalid/targets/")
		if err != nil {
			return false, err.Error()
		}
		confined := filepath.Clean(filepath.Dir(writtenPath)) == filepath.Clean(targetsDir)
		return confined, writtenPath

	default:
		t.Fatalf("SETUP_ERROR: unknown family4 kind %q", kind)
		return false, "unknown"
	}
}

func TestLayer1A_GoldenVectorsParity(t *testing.T) {
	goldenPath := os.Getenv("GOTUF_GOLDEN_JSON")
	if goldenPath == "" {
		goldenPath = filepath.Join("..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("SETUP_ERROR: read golden vectors %s: %v", goldenPath, err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("SETUP_ERROR: unmarshal golden vectors: %v", err)
	}
	if len(gf.Vectors) != gf.TotalVectors || gf.TotalVectors < 64 {
		t.Fatalf("SETUP_ERROR: unexpected golden vector count: len=%d total=%d", len(gf.Vectors), gf.TotalVectors)
	}

	var rows []parityRow
	var xs, ys []int
	perFamily := map[string]map[string]int{}
	agreed := 0

	for _, vec := range gf.Vectors {
		var goRes bool
		var detail string
		switch vec.Family {
		case "01_cve_2026_23992_zero_threshold":
			goRes, detail = evalFamily1Live(t, vec)
		case "02_ghsa_3633_keyid_double_count":
			goRes, detail = evalFamily2Live(t, vec)
		case "03_cve_2022_29173_role_rollback":
			goRes, detail = evalFamily3Live(t, vec)
		case "04_cve_2026_23991_parse_and_traversal":
			goRes, detail = evalFamily4Live(t, vec)
		default:
			t.Fatalf("SETUP_ERROR: unsupported family %q", vec.Family)
		}

		leanBit := 0
		if vec.Expected {
			leanBit = 1
		}
		goBit := 0
		if goRes {
			goBit = 1
		}
		ok := leanBit == goBit
		if ok {
			agreed++
		}
		xs = append(xs, leanBit)
		ys = append(ys, goBit)
		if perFamily[vec.Family] == nil {
			perFamily[vec.Family] = map[string]int{"total": 0, "agreed": 0}
		}
		perFamily[vec.Family]["total"]++
		if ok {
			perFamily[vec.Family]["agreed"]++
		}
		rows = append(rows, parityRow{
			ID:      vec.ID,
			Family:  vec.Family,
			Label:   vec.Label,
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  ok,
			Detail:  detail,
		})
		if !ok {
			t.Errorf("PARITY MISMATCH %s (%s): lean=%v go=%v detail=%s", vec.ID, vec.Label, vec.Expected, goRes, detail)
		}
	}

	rVal := computePearsonR(xs, ys)
	rep := parityReport{
		Layer:          "layer_1a_exported",
		TotalVectors:   gf.TotalVectors,
		CheckedVectors: len(rows),
		AgreedVectors:  agreed,
		AgreementRate:  math.Round((float64(agreed)/float64(len(rows)))*1e6) / 1e6,
		PearsonR:       rVal,
		IntegerGateOK:  20*agreed >= 17*len(rows),
		PerFamily:      perFamily,
		Rows:           rows,
	}

	if outPath := os.Getenv("GOTUF_PARITY_REPORT_1A"); outPath != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatalf("SETUP_ERROR: marshal parity report: %v", err)
		}
		if err := os.WriteFile(outPath, append(b, '\n'), 0644); err != nil {
			t.Fatalf("SETUP_ERROR: write parity report: %v", err)
		}
	}

	if agreed != len(rows) || rVal != 1.0 {
		t.Fatalf("PARITY MISMATCH: agreed=%d/%d pearson_r=%f", agreed, len(rows), rVal)
	}
}

// --- 8 Surgical CVE-Reintroduction Witness Tests (2 per CVE/GHSA family) ---

func TestWitness01a_ZeroThresholdBypass(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	k1 := genEd25519Bundle(t)
	root := metadata.Root(exp)
	root.Signed.Keys[k1.keyID] = k1.tufKey
	root.Signed.Roles[metadata.TIMESTAMP] = &metadata.Role{
		KeyIDs:    []string{k1.keyID},
		Threshold: 0,
	}
	unsignedTS := metadata.Timestamp(exp)
	if err := root.VerifyDelegate(metadata.TIMESTAMP, unsignedTS); err == nil {
		t.Fatalf("WITNESS_TUF_01A_ZERO_THRESHOLD_BYPASS: VerifyDelegate accepted unsigned timestamp with threshold=0")
	}
}

func TestWitness01b_NegThresholdDelegationBypass(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	k1 := genEd25519Bundle(t)
	parent := metadata.Targets(exp)
	parent.Signed.Delegations = &metadata.Delegations{
		Keys: map[string]*metadata.Key{k1.keyID: k1.tufKey},
		Roles: []metadata.DelegatedRole{
			{
				Name:      "role-neg-threshold",
				KeyIDs:    []string{k1.keyID},
				Threshold: -1,
				Paths:     []string{"*"},
			},
		},
	}
	unsignedChild := metadata.Targets(exp)
	if err := parent.VerifyDelegate("role-neg-threshold", unsignedChild); err == nil {
		t.Fatalf("WITNESS_TUF_01B_NEG_THRESHOLD_DELEGATION_BYPASS: VerifyDelegate accepted unsigned delegated targets with threshold=-1")
	}
}

func TestWitness02a_PKIXKeyIDDoubleCount(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	k1 := genECDSABundle(t)
	aliasKey, aliasID := makeAliasKey(t, k1.tufKey, true, "")
	if aliasID == k1.keyID {
		t.Fatalf("SETUP_ERROR: expected distinct keyIDs for ecdsa vs ecdsa-sha2-nistp256")
	}

	root := metadata.Root(exp)
	root.Signed.Keys[k1.keyID] = k1.tufKey
	root.Signed.Keys[aliasID] = aliasKey
	root.Signed.Roles[metadata.TARGETS] = &metadata.Role{
		KeyIDs:    []string{k1.keyID, aliasID},
		Threshold: 2,
	}

	targets := metadata.Targets(exp)
	sig, err := targets.Sign(k1.signer)
	if err != nil {
		t.Fatalf("SETUP_ERROR: sign targets: %v", err)
	}
	targets.Signatures = append(targets.Signatures, metadata.Signature{
		KeyID:     aliasID,
		Signature: sig.Signature,
	})

	if err := root.VerifyDelegate(metadata.TARGETS, targets); err == nil {
		t.Fatalf("WITNESS_TUF_02A_PKIX_KEYID_DOUBLE_COUNT: single ECDSA public key under 2 keyIDs satisfied threshold=2")
	}
}

func TestWitness02b_DupKeyIDSigBypass(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	k1 := genECDSABundle(t)
	root := metadata.Root(exp)
	root.Signed.Keys[k1.keyID] = k1.tufKey
	root.Signed.Roles[metadata.TARGETS] = &metadata.Role{
		KeyIDs:    []string{k1.keyID},
		Threshold: 1,
	}

	targets := metadata.Targets(exp)
	sig, err := targets.Sign(k1.signer)
	if err != nil {
		t.Fatalf("SETUP_ERROR: sign targets: %v", err)
	}
	targets.Signatures = append(targets.Signatures, *sig)
	rawBytes, err := targets.ToBytes(false)
	if err != nil {
		t.Fatalf("SETUP_ERROR: marshal dup-sig targets: %v", err)
	}

	var violations []string
	if _, err := metadata.Targets().FromBytes(rawBytes); err == nil {
		violations = append(violations, "FromBytes accepted duplicate signature keyID")
	}
	if err := root.VerifyDelegate(metadata.TARGETS, targets); err == nil {
		violations = append(violations, "VerifyDelegate accepted duplicate signature keyID")
	}
	if len(violations) > 0 {
		t.Fatalf("WITNESS_TUF_02B_DUP_KEYID_SIG_BYPASS (%d/2 clauses violated): %s", len(violations), strings.Join(violations, "; "))
	}
}

func TestWitness03a_VersionRollbackBypass(t *testing.T) {
	epoch := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	refTime := epoch.Add(1000 * time.Second)
	freshExp := epoch.Add(7200 * time.Second)

	rKey := genEd25519Bundle(t)
	tsKey := genEd25519Bundle(t)
	snKey := genEd25519Bundle(t)
	tgKey := genEd25519Bundle(t)
	_, rootBytes := makeSignedRoot(t, 1, freshExp, rKey, tsKey, snKey, tgKey)

	var violations []string

	// Clause 1: Timestamp version rollback (v2 -> v1)
	tm1, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: tm1: %v", err)
	}
	tm1.RefTime = refTime
	if _, err := tm1.UpdateTimestamp(makeSignedTimestamp(t, 2, 2, freshExp, tsKey)); err != nil {
		t.Fatalf("SETUP_ERROR: tm1 load ts v2: %v", err)
	}
	if _, err := tm1.UpdateTimestamp(makeSignedTimestamp(t, 1, 2, freshExp, tsKey)); err == nil {
		violations = append(violations, "timestamp version rolled back v2->v1")
	}

	// Clause 2: Snapshot meta version rollback inside Timestamp (snap v2 -> v1)
	tm2, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: tm2: %v", err)
	}
	tm2.RefTime = refTime
	if _, err := tm2.UpdateTimestamp(makeSignedTimestamp(t, 2, 2, freshExp, tsKey)); err != nil {
		t.Fatalf("SETUP_ERROR: tm2 load ts v2: %v", err)
	}
	if _, err := tm2.UpdateTimestamp(makeSignedTimestamp(t, 3, 1, freshExp, tsKey)); err == nil {
		violations = append(violations, "timestamp snapshot meta version rolled back v2->v1")
	}

	// Clause 3: Targets meta version rollback inside Snapshot (targets v2 -> v1)
	tm3, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: tm3: %v", err)
	}
	tm3.RefTime = refTime
	if _, err := tm3.UpdateTimestamp(makeSignedTimestamp(t, 1, 1, freshExp, tsKey)); err != nil {
		t.Fatalf("SETUP_ERROR: tm3 ts1: %v", err)
	}
	if _, err := tm3.UpdateSnapshot(makeSignedSnapshot(t, 1, 2, freshExp, snKey), false); err != nil {
		t.Fatalf("SETUP_ERROR: tm3 sn1: %v", err)
	}
	tm3b, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: tm3b: %v", err)
	}
	tm3b.RefTime = refTime
	if _, err := tm3b.UpdateTimestamp(makeSignedTimestamp(t, 2, 2, freshExp, tsKey)); err != nil {
		t.Fatalf("SETUP_ERROR: tm3b ts2: %v", err)
	}
	tm3b.Snapshot = tm3.Snapshot
	if _, err := tm3b.UpdateSnapshot(makeSignedSnapshot(t, 2, 1, freshExp, snKey), false); err == nil {
		violations = append(violations, "snapshot targets meta version rolled back v2->v1")
	}

	if len(violations) > 0 {
		t.Fatalf("WITNESS_TUF_03A_VERSION_ROLLBACK_BYPASS (%d/3 clauses violated): %s", len(violations), strings.Join(violations, "; "))
	}
}

func TestWitness03b_ExpiryFreezeBypass(t *testing.T) {
	epoch := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	refTime := epoch.Add(5000 * time.Second)
	freshExp := epoch.Add(9000 * time.Second)
	expiredExp := epoch.Add(4000 * time.Second)

	rKey := genEd25519Bundle(t)
	tsKey := genEd25519Bundle(t)
	snKey := genEd25519Bundle(t)
	tgKey := genEd25519Bundle(t)
	_, rootBytes := makeSignedRoot(t, 1, freshExp, rKey, tsKey, snKey, tgKey)

	var violations []string

	// Clause 1: Expired timestamp
	tm1, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: tm1: %v", err)
	}
	tm1.RefTime = refTime
	if _, err := tm1.UpdateTimestamp(makeSignedTimestamp(t, 1, 1, expiredExp, tsKey)); !errors.Is(err, &metadata.ErrExpiredMetadata{}) {
		violations = append(violations, fmt.Sprintf("expired timestamp accepted or wrong err: %v", err))
	}

	// Clause 2: Expired snapshot
	tm2, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: tm2: %v", err)
	}
	tm2.RefTime = refTime
	if _, err := tm2.UpdateTimestamp(makeSignedTimestamp(t, 1, 1, freshExp, tsKey)); err != nil {
		t.Fatalf("SETUP_ERROR: tm2 ts: %v", err)
	}
	if _, err := tm2.UpdateSnapshot(makeSignedSnapshot(t, 1, 1, expiredExp, snKey), false); !errors.Is(err, &metadata.ErrExpiredMetadata{}) {
		violations = append(violations, fmt.Sprintf("expired snapshot accepted or wrong err: %v", err))
	}

	// Clause 3: Expired targets
	tm3, err := trustedmetadata.New(rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: tm3: %v", err)
	}
	tm3.RefTime = refTime
	if _, err := tm3.UpdateTimestamp(makeSignedTimestamp(t, 1, 1, freshExp, tsKey)); err != nil {
		t.Fatalf("SETUP_ERROR: tm3 ts: %v", err)
	}
	if _, err := tm3.UpdateSnapshot(makeSignedSnapshot(t, 1, 1, freshExp, snKey), false); err != nil {
		t.Fatalf("SETUP_ERROR: tm3 sn: %v", err)
	}
	if _, err := tm3.UpdateTargets(makeSignedTargets(t, 1, expiredExp, tgKey)); !errors.Is(err, &metadata.ErrExpiredMetadata{}) {
		violations = append(violations, fmt.Sprintf("expired targets accepted or wrong err: %v", err))
	}

	if len(violations) > 0 {
		t.Fatalf("WITNESS_TUF_03B_EXPIRY_FREEZE_BYPASS (%d/3 clauses violated): %s", len(violations), strings.Join(violations, "; "))
	}
}

func TestWitness04a_CheckTypePanicDoS(t *testing.T) {
	malformedInputs := [][]byte{
		[]byte(`{"signed":"not-an-object"}`),
		[]byte(`{"signed":{"_type":123}}`),
		[]byte(`{}`),
	}
	var panics []string
	for _, raw := range malformedInputs {
		func(payload []byte) {
			defer func() {
				if r := recover(); r != nil {
					panics = append(panics, fmt.Sprintf("payload=%s panic=%v", string(payload), r))
				}
			}()
			_, err := metadata.Root().FromBytes(payload)
			if err == nil {
				panics = append(panics, fmt.Sprintf("payload=%s unexpectedly succeeded", string(payload)))
			}
		}(raw)
	}
	if len(panics) > 0 {
		t.Fatalf("WITNESS_TUF_04A_CHECKTYPE_PANIC_DOS (%d/3 clauses panicked): %s", len(panics), strings.Join(panics, "; "))
	}
}

func TestWitness04b_CachePathTraversal(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	rKey := genEd25519Bundle(t)
	tsKey := genEd25519Bundle(t)
	snKey := genEd25519Bundle(t)
	tgKey := genEd25519Bundle(t)
	_, rootBytes := makeSignedRoot(t, 1, exp, rKey, tsKey, snKey, tgKey)

	var violations []string

	// Clause 1 (CVE-2026-24686): multirepo.NewConfig must reject "../escaped-repo"
	mapDoc := map[string]any{
		"repositories": map[string][]string{
			"../escaped-repo": {"https://example.invalid/meta"},
		},
		"mapping": []map[string]any{
			{
				"paths":        []string{"*"},
				"repositories": []string{"../escaped-repo"},
				"threshold":    1,
				"terminating":  true,
			},
		},
	}
	mapBytes, err := json.Marshal(mapDoc)
	if err != nil {
		t.Fatalf("SETUP_ERROR: marshal map: %v", err)
	}
	if _, err := multirepo.NewConfig(mapBytes, map[string][]byte{"../escaped-repo": rootBytes}); !errors.Is(err, multirepo.ErrInvalidRepoName) {
		violations = append(violations, fmt.Sprintf("multirepo accepted traversal repoName (err=%v)", err))
	}

	// Clause 2: updater.DownloadTarget target cache confinement on "../../escaped.txt"
	tmpBase := t.TempDir()
	metaDir := filepath.Join(tmpBase, "meta")
	targetsDir := filepath.Join(tmpBase, "a", "b", "targets_cache")
	cfg, err := config.New("https://example.invalid/meta", rootBytes)
	if err != nil {
		t.Fatalf("SETUP_ERROR: config.New: %v", err)
	}
	cfg.LocalMetadataDir = metaDir
	cfg.LocalTargetsDir = targetsDir
	cfg.PrefixTargetsWithHash = false
	payload := []byte("confined-target-payload")
	sum := sha256.Sum256(payload)
	cfg.Fetcher = &memFetcher{files: map[string][]byte{"../../escaped.txt": payload}}
	up, err := updater.New(cfg)
	if err != nil {
		t.Fatalf("SETUP_ERROR: updater.New: %v", err)
	}
	tf := &metadata.TargetFiles{
		Length: int64(len(payload)),
		Hashes: metadata.Hashes{"sha256": sum[:]},
		Path:   "../../escaped.txt",
	}
	writtenPath, _, err := up.DownloadTarget(tf, "", "https://example.invalid/targets/")
	if err != nil {
		t.Fatalf("SETUP_ERROR: DownloadTarget failed: %v", err)
	}
	if filepath.Clean(filepath.Dir(writtenPath)) != filepath.Clean(targetsDir) {
		violations = append(violations, fmt.Sprintf("target cache escaped LocalTargetsDir: wrote %q outside %q", writtenPath, targetsDir))
	}

	if len(violations) > 0 {
		t.Fatalf("WITNESS_TUF_04B_CACHE_PATH_TRAVERSAL (%d/2 clauses violated): %s", len(violations), strings.Join(violations, "; "))
	}
}
