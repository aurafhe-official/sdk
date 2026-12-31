package aura

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
)

// Each digest pins the entire reference record, including the original engine and inputs.
var samplePins = map[string]string{
	"order-pass":    "09b1664c0a3d335e5e4aa18daa351a238f016cd368634fd6d49148e940330c9a",
	"order-balance": "961b358c2cf6ca70f194fa282dbf91190ac87364333667291b03fd3c8e4ad7a1",
	"order-limit":   "71134783c59eaaf58c47ebe957675d989ca6eeb8d0dbc9ec2866269860bba339",
	"order-zero":    "9c23afcfb2f9058ed16850297b313e7409921d47cb6111e170e53543ce465855",
	"borrow-equal":  "541beecd7fe2c890e1b3f767b257c726d4b8c8dac937ee4eddcbdc6efba53233",
	"borrow-excess": "bb7a41074f591f22a7fd73b96979b016166c802500d9b511a2e54df1261124f9",
	"borrow-max":    "73fead6074f41280aaeb9d9440cc557bc4a825905515262e566930ea35547199",
}

// Cases returns a fresh list of supported recorded test vectors.
func Cases() []string {
	ids := make([]string, 0, len(samplePins))
	for id := range samplePins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Receipt describes a recorded decision with no settlement.
type Receipt struct {
	Mode      string `json:"mode"`
	CaseID    string `json:"caseId"`
	Decision  bool   `json:"decision"`
	Settled   bool   `json:"settled"`
	ReceiptID string `json:"receiptId"`
}

// Sample sends a signed synthetic request and verifies the pinned response.
func Sample(ctx context.Context, id string) (Receipt, error) {
	var empty Receipt
	pin, ok := samplePins[id]
	if !ok {
		return empty, errors.New("aura: invalid case")
	}
	enc := base64.RawURLEncoding
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return empty, err
	}
	salt := make([]byte, 32)
	if _, err = rand.Read(salt); err != nil {
		return empty, err
	}
	nonce := enc.EncodeToString(salt)
	input, err := json.Marshal([]string{"aura.sandbox.v1", id, nonce})
	if err != nil {
		return empty, err
	}
	body := map[string]string{"nonce": nonce, "caseId": id, "key": enc.EncodeToString(public), "signature": enc.EncodeToString(ed25519.Sign(private, input))}
	var response struct {
		Mode                    string
		RequestSignatureChecked bool
		Receipt                 struct {
			ID, Signature string
			Record        map[string]any
		}
	}
	if err = request(ctx, "https://compute.afhe.io/v1/sandbox/jobs", "", body, &response); err != nil {
		return empty, err
	}
	r := response.Receipt
	if response.Mode != "recorded-synthetic" || !response.RequestSignatureChecked || r.ID != pin || r.Record["caseId"] != id || r.Record["source"] != response.Mode || r.Record["settled"] != false {
		return empty, invalid
	}
	decision, ok := r.Record["decision"].(bool)
	if !ok {
		return empty, invalid
	}
	canonical, err := json.Marshal(r.Record)
	if err != nil {
		return empty, invalid
	}
	hash := sha256.Sum256(canonical)
	if hex.EncodeToString(hash[:]) != pin {
		return empty, invalid
	}
	pub, err := enc.DecodeString("B2V4R7CUqmemhVQqYFHq515Dpa-woZt4K5wfea8ZCi0")
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return empty, invalid
	}
	signature, err := enc.DecodeString(r.Signature)
	if err != nil || !ed25519.Verify(pub, canonical, signature) {
		return empty, invalid
	}
	return Receipt{response.Mode, id, decision, false, pin}, nil
}
