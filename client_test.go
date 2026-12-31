package aura

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fake func(*http.Request) (*http.Response, error)

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestCompute(t *testing.T) {
	saved := transport.Transport
	defer func() { transport.Transport = saved }()
	ct := Ciphertext{"int", "test", "fixture-encrypted-A"}
	c := Client{}
	for _, deny := range []bool{false, true} {
		calls := 0
		transport.Transport = fake(func(r *http.Request) (*http.Response, error) {
			var data string
			switch r.URL.Path {
			case "/functions":
				data = `{"arity2":["AddCipherInt"]}`
			case "/health":
				data = `{"status":"ok","role":"compute","secretKeyLoaded":false,"keyId":"test"}`
				if deny {
					data = strings.Replace(data, "false", "true", 1)
				}
			case "/call":
				calls++
				content, _ := io.ReadAll(r.Body)
				if strings.TrimSpace(string(content)) != `{"args":["fixture-encrypted-A","fixture-encrypted-A"],"fn":"AddCipherInt"}` {
					t.Fatal("body")
				}
				data = `{"result":"fixture-encrypted-B"}`
			default:
				t.Fatal("unexpected path")
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(data))}, nil
		})
		out, err := c.Evaluate(context.Background(), "add", ct, ct)
		if deny && (err == nil || calls != 0) {
			t.Fatal("expected refusal")
		}
		if !deny && (err != nil || calls != 1 || out.Value != "fixture-encrypted-B") {
			t.Fatal("evaluation failed")
		}
	}
}

type localProvider int64

func (l localProvider) EncryptInt(ctx context.Context, value int64) (Ciphertext, error) {
	return Ciphertext{"int", "test", "fixture-encrypted-A"}, nil
}
func (l localProvider) DecryptInt(ctx context.Context, c Ciphertext) (int64, error) {
	return int64(l), nil
}
func TestProvider(t *testing.T) {
	saved := transport.Transport
	defer func() { transport.Transport = saved }()
	transport.Transport = fake(func(r *http.Request) (*http.Response, error) {
		data := map[string]string{
			"/health":    `{"status":"ok","role":"compute","secretKeyLoaded":false,"keyId":"test"}`,
			"/functions": `{"arity2":["AddCipherInt"]}`,
			"/call":      `{"result":"fixture-encrypted-B"}`,
		}[r.URL.Path]
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	for _, v := range []localProvider{42, 43} {
		err := (Client{}).CheckProvider(context.Background(), v)
		if (err == nil) != (v == 42) {
			t.Fatal("unexpected verification outcome")
		}
	}
}
func TestUnknownCase(t *testing.T) {
	if _, err := Sample(context.Background(), "unknown"); err == nil {
		t.Fatal("unknown case accepted")
	}
}
