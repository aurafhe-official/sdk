// Package aura connects to AURA Compute with already encrypted operands.
package aura

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"time"
)

const endpoint = "https://api.afhe.io:8443"
const maxSize = 2 << 20

var (
	keyPattern   = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,128}$")
	tokenPattern = regexp.MustCompile("^[!-~]+$")
	numeric      = regexp.MustCompile("^[0-9eE.+-]+$")
	invalid      = errors.New("aura: invalid response")
)

// Ciphertext must come from the owner's local encryption provider.
type Ciphertext struct {
	Domain string
	KeyID  string
	Value  string
}
type ServiceStatus struct {
	Sandbox    string
	NativeJobs bool
	TLS        string
}

// Client accepts an optional service credential. Its zero value is unauthenticated.
type Client struct{ token string }

func New(token string) (Client, error) {
	if token != "" && (len(token) < 16 || len(token) > 4096 || !tokenPattern.MatchString(token)) {
		return Client{}, errors.New("aura: invalid credential")
	}
	return Client{token: token}, nil
}

var transport = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func request(ctx context.Context, url, token string, body, out any) error {
	method := "GET"
	var buf bytes.Buffer
	if body != nil {
		method = "POST"
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return invalid
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, url, &buf)
	if err != nil {
		return invalid
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := transport.Do(req)
	if err != nil {
		return errors.New("aura: connection failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("aura: service rejected request")
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return invalid
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 2*maxSize+1))
	if err != nil || len(data) > 2*maxSize || json.Unmarshal(data, out) != nil {
		return invalid
	}
	return nil
}

// Status never sends a credential to the public status service.
func Status(ctx context.Context) (ServiceStatus, error) {
	var r struct {
		Sandbox    string
		NativeJobs *bool
		Service    struct{ TLS string }
	}
	if err := request(ctx, "https://compute.afhe.io/api/status", "", nil, &r); err != nil {
		return ServiceStatus{}, err
	}
	if r.NativeJobs == nil || r.Sandbox == "" || r.Service.TLS == "" {
		return ServiceStatus{}, invalid
	}
	return ServiceStatus{r.Sandbox, *r.NativeJobs, r.Service.TLS}, nil
}

func (c Client) Health(ctx context.Context) (string, error) {
	var h struct {
		Status, Role, KeyID string
		SecretKeyLoaded     *bool
	}
	if err := request(ctx, endpoint+"/health", c.token, nil, &h); err != nil {
		return "", err
	}
	if h.Status != "ok" || h.Role != "compute" || h.SecretKeyLoaded == nil || *h.SecretKeyLoaded || !keyPattern.MatchString(h.KeyID) {
		return "", errors.New("aura: compute-only service required")
	}
	return h.KeyID, nil
}

func opaque(v string) bool {
	return len(v) >= 16 && len(v) <= maxSize && tokenPattern.MatchString(v) && !numeric.MatchString(v)
}

func (c Client) Evaluate(ctx context.Context, op string, a, b Ciphertext) (Ciphertext, error) {
	var empty Ciphertext
	name := map[string]string{"add": "Add", "sub": "Substract", "mul": "Multiply", "div": "Divide"}[op]
	kind := map[string]string{"int": "Int", "float": "Float"}[a.Domain]
	if name == "" || kind == "" || a.KeyID != b.KeyID || a.Domain != b.Domain || !keyPattern.MatchString(a.KeyID) || !opaque(a.Value) || !opaque(b.Value) {
		return empty, errors.New("aura: invalid operation or operands")
	}
	fn := name + "Cipher" + kind
	var funcs struct{ Arity2 []string }
	if err := request(ctx, endpoint+"/functions", c.token, nil, &funcs); err != nil {
		return empty, err
	}
	available := false
	for _, s := range funcs.Arity2 {
		if s == fn {
			available = true
			break
		}
	}
	if !available {
		return empty, errors.New("aura: unsupported operation")
	}
	id, err := c.Health(ctx)
	if err != nil {
		return empty, err
	}
	if id != a.KeyID {
		return empty, errors.New("aura: key mismatch")
	}
	var result map[string]string
	body := map[string]any{"fn": fn, "args": []string{a.Value, b.Value}}
	if err := request(ctx, endpoint+"/call", c.token, body, &result); err != nil {
		return empty, err
	}
	if len(result) != 1 || !opaque(result["result"]) {
		return empty, invalid
	}
	return Ciphertext{a.Domain, id, result["result"]}, nil
}

// LocalProvider is implemented by the data owner. Do not export secret keys.
type LocalProvider interface {
	EncryptInt(context.Context, int64) (Ciphertext, error)
	DecryptInt(context.Context, Ciphertext) (int64, error)
}

// CheckProvider runs one synthetic addition. Nil indicates a matching result.
func (c Client) CheckProvider(ctx context.Context, p LocalProvider) error {
	if p == nil {
		return errors.New("aura: missing provider")
	}
	id, err := c.Health(ctx)
	if err != nil {
		return err
	}
	a, err := p.EncryptInt(ctx, 25)
	if err != nil {
		return errors.New("aura: local encryption failed")
	}
	b, err := p.EncryptInt(ctx, 17)
	if err != nil {
		return errors.New("aura: local encryption failed")
	}
	if a.Domain != "int" || b.Domain != "int" || a.KeyID != id || b.KeyID != id {
		return errors.New("aura: provider mismatch")
	}
	sum, err := c.Evaluate(ctx, "add", a, b)
	if err != nil {
		return err
	}
	actual, err := p.DecryptInt(ctx, sum)
	if err != nil || actual != 42 {
		return errors.New("aura: wrong result or local decryption failed")
	}
	return nil
}
