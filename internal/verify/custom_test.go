package verify

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCustomCheck(t *testing.T) {
	const key = `a/b?c="d"&e`
	var got *http.Request
	var body string
	status, answer := 200, `{"active": true}`
	v, _ := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	})
	check := func(r *Request) Result {
		t.Helper()
		if err := r.Compile(); err != nil {
			t.Fatal(err)
		}
		v.Custom = map[string]*Request{"corp": r}
		if !v.Supported("corp") || v.Supported("other") {
			t.Error("Supported does not follow Custom")
		}
		return v.Check(context.Background(), "corp", key)
	}
	live := `status == 200 && json("active") == true`

	res := check(&Request{URL: "https://api.corp.example/v1/me", Headers: map[string]string{"Authorization": "Bearer {secret}"}, Live: live})
	if res.Status != Live || res.Host != "api.corp.example" || got.Header.Get("Authorization") != "Bearer "+key || got.Header.Get("X-Original-Host") != "api.corp.example" {
		t.Errorf("header: %+v, sent %v", res, got.Header)
	}
	// the secret stays one path segment and one query value
	check(&Request{URL: "https://api.corp.example/k/{secret}/me?key={secret}&x=1", Live: live})
	if got.URL.Path != "/k/"+key+"/me" || got.URL.Query().Get("key") != key || len(got.URL.Query()) != 2 {
		t.Errorf("url: %s", got.URL)
	}
	check(&Request{Method: "POST", URL: "https://api.corp.example/", Body: `{"token": "{secret}"}`, Live: live})
	if body != `{"token": "a/b?c=\"d\"\u0026e"}` || got.Header.Get("Content-Type") != "application/json" {
		t.Errorf("JSON body: %s", body)
	}
	check(&Request{Method: "POST", URL: "https://api.corp.example/", Body: `token={secret}&x=1`, Live: live})
	if body != `token=a%2Fb%3Fc%3D%22d%22%26e&x=1` {
		t.Errorf("form body: %s", body)
	}

	header := &Request{URL: "https://api.corp.example/", Headers: map[string]string{"X-Key": "{secret}"}, Live: live}
	for _, tc := range []struct {
		status int
		answer string
		want   Status
	}{
		{200, `{"active": false}`, Unknown}, {200, "<html>", Unknown}, {401, "", Rejected}, {403, "", Rejected}, {500, "", Unknown},
	} {
		status, answer = tc.status, tc.answer
		if res := check(header); res.Status != tc.want {
			t.Errorf("%d %s: %v, want %v", tc.status, tc.answer, res.Status, tc.want)
		}
	}
	status, answer = 200, `{"active": false}`
	header.Rejected = `json("active") == false`
	if res := check(header); res.Status != Rejected {
		t.Errorf("own rejected condition: %v", res)
	}
	header.Rejected = "status == 200"
	answer = `{"active": true}`
	if res := check(header); res.Status != Unknown {
		t.Errorf("contradicting conditions: %v", res)
	}
}

func TestCustomCheckDoesNotFollowRedirects(t *testing.T) {
	v, f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/", http.StatusFound)
	})
	r := &Request{URL: "https://api.corp.example/", Headers: map[string]string{"X-Key": "{secret}"}, Live: "status == 200"}
	if err := r.Compile(); err != nil {
		t.Fatal(err)
	}
	v.Custom = map[string]*Request{"corp": r}
	if res := v.Check(context.Background(), "corp", "k"); res.Status != Unknown || len(f.seen) != 1 {
		t.Errorf("%v after %d requests", res, len(f.seen))
	}
}

func TestCustomCheckMistakes(t *testing.T) {
	ok := func() *Request {
		return &Request{URL: "https://a.example/", Headers: map[string]string{"X-Key": "{secret}"}, Live: "status == 200"}
	}
	for want, change := range map[string]func(*Request){
		"GET or POST":        func(r *Request) { r.Method = "DELETE" },
		"has a body":         func(r *Request) { r.Body = "x" },
		"must start with":    func(r *Request) { r.URL = "http://a.example/" },
		"without a user":     func(r *Request) { r.URL = "https://u:{secret}@a.example/" },
		"part of the host":   func(r *Request) { r.URL = "https://{secret}.a.example/" },
		"is not a header":    func(r *Request) { r.Headers["X Key"] = "x" },
		"not a header":       func(r *Request) { r.Headers["X"] = "a\r\nb" },
		"comes from the url": func(r *Request) { r.Headers["host"] = "b.example" },
		"does not carry":     func(r *Request) { r.Headers = nil },
		// a fragment is never sent to the server, so a secret only there is not carried
		"never sent":        func(r *Request) { r.URL, r.Headers = "https://a.example/me#{secret}", nil },
		`"live" is missing`: func(r *Request) { r.Live = "" },
		"live: at":          func(r *Request) { r.Live = "stats == 200" },
		"rejected: ":        func(r *Request) { r.Rejected = "status" },
	} {
		r := ok()
		change(r)
		if err := r.Compile(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want one with %q", err, want)
		}
	}
	if err := ok().Compile(); err != nil {
		t.Error(err)
	}
	// a fragment alongside a secret that is carried is harmless
	r := ok()
	r.URL = "https://a.example/me#{secret}"
	if err := r.Compile(); err != nil {
		t.Error(err)
	}
}
